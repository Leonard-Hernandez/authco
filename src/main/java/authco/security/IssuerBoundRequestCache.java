package authco.security;

import java.net.URI;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.savedrequest.CookieRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import authco.config.Issuers;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Remembers the authorization request that sent a user to /login in a cookie instead of
 * the HTTP session. The session lives in memory: it expires after 30 idle minutes and
 * dies with the pod, and a login finished after that landed on "/" instead of going
 * back to the app.
 *
 * <p>
 * The cookie is client input, and {@link CookieRequestCache} redirects to whatever URL
 * it holds, host included (a sibling subdomain can plant it). Only the authorization
 * endpoint of one of our own issuers is honored; anything else is dropped as if nothing
 * had been saved.
 */
public final class IssuerBoundRequestCache implements RequestCache {

    private final CookieRequestCache cookie = new CookieRequestCache();

    private final Issuers issuers;

    private final String authorizationEndpoint;

    public IssuerBoundRequestCache(Issuers issuers, String authorizationEndpoint) {
        this.issuers = issuers;
        this.authorizationEndpoint = authorizationEndpoint;
        // Only an authorization request is worth coming back to: anything else that ends
        // up at /login (a favicon, a stray page) must not overwrite it.
        cookie.setRequestMatcher(PathPatternRequestMatcher.pathPattern(HttpMethod.GET, authorizationEndpoint));
    }

    @Override
    public void saveRequest(HttpServletRequest request, HttpServletResponse response) {
        cookie.saveRequest(request, response);
    }

    @Override
    public SavedRequest getRequest(HttpServletRequest request, HttpServletResponse response) {
        try {
            SavedRequest saved = cookie.getRequest(request, response);
            if (saved == null || isOwnAuthorizationEndpoint(saved.getRedirectUrl())) {
                return saved;
            }
        }
        catch (RuntimeException ex) {
            // A value that does not parse back into a URL (CookieRequestCache and
            // SavedRequest throw on some) is a bad cookie, not a server error.
        }
        // Not ours: forget it instead of checking it again on every request.
        cookie.removeRequest(request, response);
        return null;
    }

    /**
     * CookieRequestCache only matches a request whose URL equals the saved one, which is
     * already on our own host. Going through {@link #getRequest} first still drops a
     * cookie that is not ours. On a match the cookie is cleared, so the replayed
     * authorization request consumes it.
     */
    @Override
    public HttpServletRequest getMatchingRequest(HttpServletRequest request, HttpServletResponse response) {
        return getRequest(request, response) == null ? null : cookie.getMatchingRequest(request, response);
    }

    @Override
    public void removeRequest(HttpServletRequest request, HttpServletResponse response) {
        cookie.removeRequest(request, response);
    }

    // Same origin and context path as one of our issuers, and exactly its authorization
    // endpoint (any query): never another host, never another path of ours. Only the part
    // before the query is parsed, so an unusual character in a parameter cannot reject a
    // genuine request.
    private boolean isOwnAuthorizationEndpoint(String url) {
        String endpoint = url.split("[?#]", 2)[0];
        String path = URI.create(endpoint).getRawPath();
        return issuers.issuerOf(endpoint)
                .map(issuer -> URI.create(issuer).getRawPath() + authorizationEndpoint)
                .filter(expected -> expected.equals(path))
                .isPresent();
    }

}
