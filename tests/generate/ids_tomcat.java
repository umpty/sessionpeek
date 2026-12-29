import java.io.*;
import java.util.*;
import org.apache.catalina.util.StandardSessionIdGenerator;

public class ids_tomcat {
    public static void main(String[] args) throws Exception {
        var generator = new StandardSessionIdGenerator();
        generator.setSessionIdLength(16);
        generator.init();
        generator.start();
        var rows = new ArrayList<String>();
        for (int n = 0; n < 1000; n++) {
            rows.add("{\"format\":\"id-tomcat\",\"value\":\"" + generator.generateSessionId() + "\"}");
        }
        try (var out = new PrintWriter(args[0] + "/ids-tomcat.jsonl")) { rows.forEach(out::println); }
        System.out.println("written " + rows.size());
    }
}
