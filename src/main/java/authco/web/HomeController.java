package authco.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Where a login ends when no app is waiting for it: /login opened directly, or an
 * authorization request that could not be remembered. Without it that was a 404.
 */
@Controller
public class HomeController {

    @GetMapping("/")
    public String home() {
        return "home";
    }

}
