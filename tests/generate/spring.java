import java.io.*;
import java.util.*;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.*;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.authentication.rememberme.*;

public class spring {
    public static void main(String[] args) throws Exception {
        var rows = new ArrayList<String>();
        for (int n = 0; n < 20; n++) {
            var user = User.withUsername("user" + n).password("{noop}fake-password-" + n).roles("USER").build();
            var service = new TokenBasedRememberMeServices("fake-spring-key-" + n, new InMemoryUserDetailsManager(user),
                n % 2 == 0 ? TokenBasedRememberMeServices.RememberMeTokenAlgorithm.SHA256 : TokenBasedRememberMeServices.RememberMeTokenAlgorithm.MD5);
            service.setAlwaysRemember(true);
            var request = new MockHttpServletRequest();
            var response = new MockHttpServletResponse();
            service.loginSuccess(request, response, new UsernamePasswordAuthenticationToken(user, user.getPassword()));
            var value = response.getCookie("remember-me").getValue();
            rows.add("{\"format\":\"spring\",\"value\":\"" + value + "\",\"algorithm\":\"" + (n % 2 == 0 ? "SHA256" : "MD5") + "\",\"user\":\"user" + n + "\"}");
        }
        try (var out = new PrintWriter(args[0] + "/spring.jsonl")) { rows.forEach(out::println); }
        System.out.println("written " + rows.size());
    }
}
