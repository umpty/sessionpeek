import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;

public class fetch {
    public static void main(String[] args) throws Exception {
        var client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
        var response = client.send(HttpRequest.newBuilder(URI.create(args[0])).build(), HttpResponse.BodyHandlers.ofFile(Path.of(args[1])));
        if (response.statusCode() != 200) throw new IOException("status " + response.statusCode());
    }
}
