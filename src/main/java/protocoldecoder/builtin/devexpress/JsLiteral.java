package protocoldecoder.builtin.devexpress;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.google.gson.internal.LazilyParsedNumber;

import java.math.BigInteger;

/**
 * Parser for the JavaScript object literals DevExpress writes after {@code /*DX*}{@code /(}. These are
 * evaluated by the browser, not parsed as JSON, so they may use JS-only syntax that Gson's lenient
 * mode rejects: {@code \xHH}, {@code \v}, {@code \0}, code-point escapes and identity escapes such as
 * {@code \&} in strings, line continuations, comments, trailing commas, hex numbers, {@code undefined}
 * and {@code new Date(…)}.
 *
 * <p>{@link Result#lossy()} is set when the tree cannot be written back as an equivalent literal
 * ({@code undefined} becomes {@code null}, {@code new Date(…)} becomes its source text, hex numbers
 * become decimals), so callers can refuse to offer the result for editing.
 */
final class JsLiteral {

    record Result(JsonElement value, int end, boolean lossy) { }

    private static final int MAX_DEPTH = 512;
    private static final java.util.regex.Pattern JSON_NUMBER =
            java.util.regex.Pattern.compile("-?(?:0|[1-9]\\d*)(?:\\.\\d+)?(?:[eE][+-]?\\d+)?");

    private final String s;
    private int i;
    private boolean lossy;

    private JsLiteral(String s, int start) {
        this.s = s;
        this.i = start;
    }

    /** Parses the whole string as one literal; returns null if it isn't one. */
    static Result parse(String s) {
        Result r = parsePrefix(s, 0);
        if (r == null) return null;
        JsLiteral p = new JsLiteral(s, r.end());
        try {
            p.ws();
        } catch (Bad e) {
            return null;
        }
        return p.i == s.length() ? r : null;
    }

    /** Parses one literal starting at {@code start}; {@link Result#end()} is the index just past it. */
    static Result parsePrefix(String s, int start) {
        JsLiteral p = new JsLiteral(s, start);
        try {
            p.ws();
            JsonElement v = p.value(0);
            return new Result(v, p.i, p.lossy);
        } catch (Bad | StackOverflowError e) {
            return null;
        }
    }

    private static final class Bad extends Exception {
        Bad() {
            super(null, null, false, false);
        }
    }

    private Bad bad() {
        return new Bad();
    }

    private JsonElement value(int depth) throws Bad {
        if (depth > MAX_DEPTH) throw bad();
        if (i >= s.length()) throw bad();
        char c = s.charAt(i);
        if (c == '{') return object(depth);
        if (c == '[') return array(depth);
        if (c == '\'' || c == '"') return new JsonPrimitive(string());
        if (c == '-' || c == '+' || c == '.' || (c >= '0' && c <= '9')) return number();
        if (isIdStart(c)) return word(depth);
        throw bad();
    }

    private JsonObject object(int depth) throws Bad {
        JsonObject o = new JsonObject();
        i++; // {
        ws();
        while (true) {
            if (peek() == '}') { i++; return o; }
            String key;
            char c = peek();
            if (c == '\'' || c == '"') key = string();
            else if (isIdStart(c)) key = ident();
            else if (c >= '0' && c <= '9') key = number().getAsString();
            else throw bad();
            ws();
            if (peek() != ':') throw bad();
            i++;
            ws();
            o.add(key, value(depth + 1));
            ws();
            c = peek();
            if (c == ',') { i++; ws(); continue; }
            if (c == '}') { i++; return o; }
            throw bad();
        }
    }

    private JsonArray array(int depth) throws Bad {
        JsonArray a = new JsonArray();
        i++; // [
        ws();
        while (true) {
            if (peek() == ']') { i++; return a; }
            a.add(value(depth + 1));
            ws();
            char c = peek();
            if (c == ',') { i++; ws(); continue; }
            if (c == ']') { i++; return a; }
            throw bad();
        }
    }

    private JsonElement word(int depth) throws Bad {
        String w = ident();
        switch (w) {
            case "true": return new JsonPrimitive(true);
            case "false": return new JsonPrimitive(false);
            case "null": return JsonNull.INSTANCE;
            case "undefined": lossy = true; return JsonNull.INSTANCE;
            case "NaN": case "Infinity": return new JsonPrimitive(new LazilyParsedNumber(w));
            case "new": return construct(depth);
            default: throw bad();
        }
    }

    /** {@code new Date(…)} (or another constructor over plain literal arguments) as its source text. */
    private JsonElement construct(int depth) throws Bad {
        int start = i - 3;
        ws();
        if (i >= s.length() || !isIdStart(s.charAt(i))) throw bad();
        ident();
        ws();
        if (peek() != '(') throw bad();
        i++;
        ws();
        while (peek() != ')') {
            value(depth + 1);
            ws();
            if (peek() == ',') { i++; ws(); }
            else if (peek() != ')') throw bad();
        }
        i++;
        lossy = true;
        return new JsonPrimitive(s.substring(start, i));
    }

    private JsonElement number() throws Bad {
        int start = i;
        boolean neg = false;
        if (peek() == '+' || peek() == '-') {
            neg = s.charAt(i) == '-';
            if (s.charAt(i) == '+') lossy = true;
            i++;
        }
        if (s.startsWith("Infinity", i)) {
            i += 8;
            return new JsonPrimitive(new LazilyParsedNumber(neg ? "-Infinity" : "Infinity"));
        }
        if (peek() == '0' && i + 1 < s.length() && (s.charAt(i + 1) | 0x20) == 'x') {
            i += 2;
            int h = i;
            while (i < s.length() && Character.digit(s.charAt(i), 16) >= 0) i++;
            if (i == h) throw bad();
            lossy = true;
            BigInteger v = new BigInteger(s.substring(h, i), 16);
            return new JsonPrimitive(new LazilyParsedNumber((neg ? v.negate() : v).toString()));
        }
        int digits = 0;
        while (i < s.length() && Character.isDigit(s.charAt(i))) { i++; digits++; }
        if (i < s.length() && s.charAt(i) == '.') {
            i++;
            while (i < s.length() && Character.isDigit(s.charAt(i))) { i++; digits++; }
        }
        if (digits == 0) throw bad();
        if (i < s.length() && (s.charAt(i) | 0x20) == 'e') {
            i++;
            if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
            int e = i;
            while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            if (i == e) throw bad();
        }
        String text = s.substring(start, i);
        if (text.startsWith("+")) text = text.substring(1);
        // JSON forbids ".5", "5." and leading zeros; normalise so the value can be re-serialised.
        if (!JSON_NUMBER.matcher(text).matches()) {
            try {
                text = new java.math.BigDecimal(text).toString();
            } catch (NumberFormatException ex) {
                throw bad();
            }
            lossy = true;
        }
        return new JsonPrimitive(new LazilyParsedNumber(text));
    }

    private String string() throws Bad {
        char q = s.charAt(i++);
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (i >= s.length()) throw bad();
            char c = s.charAt(i++);
            if (c == q) return sb.toString();
            if (c != '\\') { sb.append(c); continue; }
            if (i >= s.length()) throw bad();
            char e = s.charAt(i++);
            switch (e) {
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'v': sb.append('\u000B'); break;
                case '0':
                    if (i < s.length() && Character.isDigit(s.charAt(i))) throw bad(); // legacy octal
                    sb.append('\0');
                    break;
                case 'x': sb.append((char) hex(2)); break;
                case 'u':
                    if (peek() == '{') {
                        i++;
                        int end = s.indexOf('}', i);
                        if (end < 0 || end == i || end - i > 6) throw bad();
                        int cp;
                        try {
                            cp = Integer.parseInt(s.substring(i, end), 16);
                        } catch (NumberFormatException ex) {
                            throw bad();
                        }
                        if (!Character.isValidCodePoint(cp)) throw bad();
                        sb.appendCodePoint(cp);
                        i = end + 1;
                    } else {
                        sb.append((char) hex(4));
                    }
                    break;
                case '\r':
                    if (i < s.length() && s.charAt(i) == '\n') i++;
                    break; // line continuation
                case '\n': case ' ': case ' ':
                    break; // line continuation
                default:
                    sb.append(e); // \' \" \\ \/ and JS identity escapes like \&
            }
        }
    }

    private int hex(int n) throws Bad {
        if (i + n > s.length()) throw bad();
        int v = 0;
        for (int k = 0; k < n; k++) {
            int d = Character.digit(s.charAt(i + k), 16);
            if (d < 0) throw bad();
            v = v * 16 + d;
        }
        i += n;
        return v;
    }

    private String ident() {
        int start = i;
        while (i < s.length() && isIdPart(s.charAt(i))) i++;
        return s.substring(start, i);
    }

    private static boolean isIdStart(char c) {
        return Character.isLetter(c) || c == '_' || c == '$';
    }

    private static boolean isIdPart(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$';
    }

    private char peek() {
        return i < s.length() ? s.charAt(i) : '\0';
    }

    /** Skips whitespace and JS comments. */
    private void ws() throws Bad {
        while (i < s.length()) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c) || c == ' ' || c == '﻿') {
                i++;
            } else if (c == '/' && i + 1 < s.length() && s.charAt(i + 1) == '/') {
                while (i < s.length() && s.charAt(i) != '\n' && s.charAt(i) != '\r') i++;
            } else if (c == '/' && i + 1 < s.length() && s.charAt(i + 1) == '*') {
                int end = s.indexOf("*/", i + 2);
                if (end < 0) throw bad();
                i = end + 2;
            } else {
                return;
            }
        }
    }
}
