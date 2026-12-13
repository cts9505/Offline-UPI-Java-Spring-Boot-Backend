package com.demo.upimesh.core;

import java.util.*;
import java.util.regex.*;

/** Minimal JSON: reads flat objects, writes maps, lists, records, strings, numbers and booleans. */
public final class Json {
    private static final String STR = "\"((?:[^\"\\\\\\x00-\\x1f]|\\\\.)*+)\"";
    private static final Pattern FIELD = Pattern.compile(
            "\\s*" + STR + "\\s*:\\s*(?:" + STR + "|(-?\\d{1,19}|true|false|null))\\s*");

    /** Numbers and booleans are returned as their text; null fields are omitted. */
    public static Map<String, String> parseFlat(String json) {
        String s = json.strip();
        if (s.length() < 2 || s.charAt(0) != '{' || s.charAt(s.length() - 1) != '}') {
            throw new IllegalArgumentException("not an object");
        }
        s = s.substring(1, s.length() - 1);
        Map<String, String> out = new HashMap<>();
        Set<String> seen = new HashSet<>();
        Matcher m = FIELD.matcher(s);
        int pos = 0;
        while (true) {
            m.region(pos, s.length());
            if (!m.lookingAt()) throw new IllegalArgumentException("bad field");
            String key = unescape(m.group(1));
            if (!seen.add(key)) throw new IllegalArgumentException("repeated field");
            if (m.group(2) != null) out.put(key, unescape(m.group(2)));
            else if (!m.group(3).equals("null")) out.put(key, m.group(3));
            pos = m.end();
            if (pos == s.length()) return out;
            if (s.charAt(pos++) != ',') throw new IllegalArgumentException("expected comma");
        }
    }

    private static String unescape(String s) {
        if (s.indexOf('\\') < 0) return s;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\') { b.append(c); continue; }
            char e = s.charAt(++i);
            switch (e) {
                case 'n' -> b.append('\n');
                case 't' -> b.append('\t');
                case 'r' -> b.append('\r');
                case 'b' -> b.append('\b');
                case 'f' -> b.append('\f');
                case '"', '\\', '/' -> b.append(e);
                case 'u' -> {
                    b.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                    i += 4;
                }
                default -> throw new IllegalArgumentException("bad escape");
            }
        }
        return b.toString();
    }

    public static String write(Object value) {
        StringBuilder b = new StringBuilder();
        write(b, value);
        return b.toString();
    }

    private static void write(StringBuilder b, Object v) {
        if (v == null) b.append("null");
        else if (v instanceof Number || v instanceof Boolean) b.append(v);
        else if (v instanceof Map<?, ?> map) {
            b.append('{');
            String sep = "";
            for (Map.Entry<?, ?> e : map.entrySet()) {
                b.append(sep);
                quote(b, String.valueOf(e.getKey()));
                b.append(':');
                write(b, e.getValue());
                sep = ",";
            }
            b.append('}');
        } else if (v instanceof Iterable<?> list) {
            b.append('[');
            String sep = "";
            for (Object o : list) { b.append(sep); write(b, o); sep = ","; }
            b.append(']');
        } else if (v instanceof Record r) {
            Map<String, Object> fields = new LinkedHashMap<>();
            for (var c : r.getClass().getRecordComponents()) {
                try {
                    fields.put(c.getName(), c.getAccessor().invoke(r));
                } catch (ReflectiveOperationException e) {
                    throw new IllegalStateException(e);
                }
            }
            write(b, fields);
        } else quote(b, v.toString());
    }

    private static void quote(StringBuilder b, String s) {
        b.append('"');
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c == '<' || c == '>') b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        b.append('"');
    }
}
