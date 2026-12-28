import java.io.*;
import java.util.*;

public class java {
    public static void main(String[] args) throws Exception {
        var rows = new ArrayList<String>();
        for (int n = 0; n < 20; n++) {
            var map = new HashMap<String, Object>();
            map.put("userId", 1000L + n);
            map.put("email", "user" + n + "@example.com");
            map.put("roles", new ArrayList<>(List.of("user", n % 2 == 1 ? "admin" : "guest")));
            var bytes = new ByteArrayOutputStream();
            try (var out = new ObjectOutputStream(bytes)) { out.writeObject(map); }
            var raw = bytes.toByteArray();
            rows.add(row(Base64.getEncoder().encodeToString(raw)));
            rows.add(row(Base64.getUrlEncoder().withoutPadding().encodeToString(raw)));
        }
        try (var out = new PrintWriter(args[0] + "/java.jsonl")) { rows.forEach(out::println); }
        System.out.println("written " + rows.size());
    }

    static String row(String value) { return "{\"format\":\"java\",\"value\":\"" + value + "\"}"; }
}
