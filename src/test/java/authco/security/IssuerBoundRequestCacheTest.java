package authco.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.savedrequest.SavedRequest;

import authco.config.Issuers;
import jakarta.servlet.http.Cookie;

class IssuerBoundRequestCacheTest {

    private static final String COOKIE = "REDIRECT_URI";

    private final IssuerBoundRequestCache cache = new IssuerBoundRequestCache(
            new Issuers(List.of("https://restauco.test/authco", "https://barberco.test/authco")),
            "/oauth2/authorize");

    @ParameterizedTest
    @ValueSource(strings = {
            "https://restauco.test/authco/oauth2/authorize?response_type=code&client_id=restauco-app&state=s",
            // Second configured issuer: every app gets back to its own origin.
            "https://barberco.test/authco/oauth2/authorize?response_type=code&client_id=barberco",
            // A character java.net.URI rejects in the query must not reject the request.
            "https://restauco.test/authco/oauth2/authorize?state=a|b" })
    @DisplayName("an authorization request of one of our issuers is honored")
    void ownAuthorizationRequestHonored(String url) {
        SavedRequest saved = cache.getRequest(withCookie(encode(url)), new MockHttpServletResponse());

        assertNotNull(saved);
        assertEquals(url, saved.getRedirectUrl());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://evil.example/authco/oauth2/authorize?client_id=restauco-app",
            "https://restauco.test.evil.example/authco/oauth2/authorize",
            "http://restauco.test/authco/oauth2/authorize",
            "https://restauco.test:8443/authco/oauth2/authorize",
            "https://restauco.test/authco/admin/users",
            "https://restauco.test/authco/oauth2/authorize/extra",
            "https://restauco.test/authco/oauth2/../admin/users",
            "https://restauco.test/other/oauth2/authorize" })
    @DisplayName("any other host or path is dropped and the cookie cleared")
    void foreignTargetDropped(String url) {
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertNull(cache.getRequest(withCookie(encode(url)), response));
        assertCookieCleared(response);
    }

    @ParameterizedTest
    @ValueSource(strings = { "not base64 at all!", "Z2FyYmFnZQ==" /* "garbage" */,
            "amF2YXNjcmlwdDphbGVydCgxKQ==" /* "javascript:alert(1)" */, "aHR0cDovLw==" /* "http://" */,
            "aHR0cHM6Ly9yZXN0YXVjby50ZXN0OmFiYy9hdXRoY28=" /* "https://restauco.test:abc/authco" */ })
    @DisplayName("an unreadable cookie means nothing was saved, never an error")
    void garbageCookieIgnored(String value) {
        assertNull(cache.getRequest(withCookie(value), new MockHttpServletResponse()));
    }

    @Test
    @DisplayName("without the cookie there is nothing saved and nothing to clear")
    void noCookie() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertNull(cache.getRequest(new MockHttpServletRequest(), response));
        assertNull(response.getCookie(COOKIE));
    }

    @Test
    @DisplayName("only GET requests to the authorization endpoint are saved")
    void savesOnlyAuthorizationRequests() {
        MockHttpServletResponse authorize = new MockHttpServletResponse();
        cache.saveRequest(request("GET", "/oauth2/authorize"), authorize);
        assertNotNull(authorize.getCookie(COOKIE));

        MockHttpServletResponse favicon = new MockHttpServletResponse();
        cache.saveRequest(request("GET", "/favicon.ico"), favicon);
        assertNull(favicon.getCookie(COOKIE));

        MockHttpServletResponse post = new MockHttpServletResponse();
        cache.saveRequest(request("POST", "/oauth2/authorize"), post);
        assertNull(post.getCookie(COOKIE));
    }

    @Test
    @DisplayName("the replayed authorization request matches and consumes the cookie")
    void replayConsumesCookie() {
        MockHttpServletResponse saved = new MockHttpServletResponse();
        MockHttpServletRequest original = request("GET", "/oauth2/authorize");
        original.setQueryString("response_type=code&client_id=restauco-app");
        cache.saveRequest(original, saved);

        MockHttpServletRequest replay = request("GET", "/oauth2/authorize");
        replay.setQueryString("response_type=code&client_id=restauco-app");
        replay.setCookies(saved.getCookie(COOKIE));
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertNotNull(cache.getMatchingRequest(replay, response));
        assertCookieCleared(response);
    }

    private static MockHttpServletRequest request(String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/authco" + path);
        request.setScheme("https");
        request.setSecure(true);
        request.setServerName("restauco.test");
        request.setServerPort(443);
        request.setContextPath("/authco");
        return request;
    }

    private static MockHttpServletRequest withCookie(String value) {
        MockHttpServletRequest request = request("GET", "/login/oauth2/code/google");
        request.setCookies(new Cookie(COOKIE, value));
        return request;
    }

    private static String encode(String url) {
        return Base64.getEncoder().encodeToString(url.getBytes(StandardCharsets.UTF_8));
    }

    private static void assertCookieCleared(MockHttpServletResponse response) {
        Cookie cleared = response.getCookie(COOKIE);
        assertNotNull(cleared);
        assertEquals(0, cleared.getMaxAge());
    }

}
