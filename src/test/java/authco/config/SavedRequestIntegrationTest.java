package authco.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;

import jakarta.servlet.http.Cookie;

/**
 * A login finished after the HTTP session is gone (30 idle minutes on the login page, or
 * a pod restart) still goes back to the authorization request that started it, instead
 * of ending on "/". The request is kept in a cookie, shared by both security chains.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestContainerConfig.class)
@ActiveProfiles("test")
class SavedRequestIntegrationTest {

    // The test profile's issuer (authco.issuer default).
    private static final String ISSUER = "http://localhost:8087/authco";
    private static final String CLIENT_ID = "saved-request-client";
    private static final String REDIRECT_URI = "http://localhost:4200/auth/callback";
    private static final String COOKIE = "REDIRECT_URI";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RegisteredClientRepository registeredClientRepository;

    @Autowired
    private List<SecurityFilterChain> securityFilterChains;

    @BeforeEach
    void registerClient() {
        if (registeredClientRepository.findByClientId(CLIENT_ID) != null) {
            return;
        }
        registeredClientRepository.save(RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(CLIENT_ID)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(REDIRECT_URI)
                .scope(OidcScopes.OPENID)
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .build());
    }

    @Test
    @DisplayName("an anonymous authorization request goes to /login and is saved in a cookie")
    void authorizationRequestSavedInCookie() throws Exception {
        MockHttpServletResponse response = startAuthorization();

        assertThat(response.getHeader(HttpHeaders.LOCATION)).endsWith("/authco/login");
        assertThat(response.getCookie(COOKIE)).isNotNull();
        assertThat(response.getCookie(COOKIE).getPath()).isEqualTo("/authco");
        assertThat(response.getCookie(COOKIE).isHttpOnly()).isTrue();
    }

    @Test
    @DisplayName("a login finished without the original session goes back to the authorization request")
    void loginWithoutSessionReturnsToAuthorization() throws Exception {
        Cookie saved = startAuthorization().getCookie(COOKIE);

        assertThat(finishLoginInNewSession(saved).getRedirectedUrl())
                .startsWith(ISSUER + "/oauth2/authorize?")
                .contains("client_id=" + CLIENT_ID)
                .contains("state=state-123");
    }

    @Test
    @DisplayName("the replayed authorization request issues the code and clears the cookie")
    void replayIssuesCodeAndClearsCookie() throws Exception {
        Cookie saved = startAuthorization().getCookie(COOKIE);
        String authorization = finishLoginInNewSession(saved).getRedirectedUrl();

        MockHttpServletResponse replay = mockMvc.perform(get(URI.create(authorization))
                .contextPath("/authco")
                .cookie(saved)
                .with(user("someone")))
                .andExpect(status().isFound())
                .andReturn().getResponse();

        assertThat(replay.getHeader(HttpHeaders.LOCATION)).startsWith(REDIRECT_URI + "?code=");
        assertThat(replay.getCookie(COOKIE)).isNotNull();
        assertThat(replay.getCookie(COOKIE).getMaxAge()).isZero();
    }

    @Test
    @DisplayName("a login with nowhere to go back to lands on a page, not a 404")
    void homeAfterLogin() throws Exception {
        mockMvc.perform(get(ISSUER + "/").contextPath("/authco").with(user("someone")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Ya iniciaste sesión")));
    }

    private MockHttpServletResponse startAuthorization() throws Exception {
        return mockMvc.perform(get(ISSUER + "/oauth2/authorize").contextPath("/authco")
                .accept(MediaType.TEXT_HTML)
                .queryParam("response_type", "code")
                .queryParam("client_id", CLIENT_ID)
                .queryParam("redirect_uri", REDIRECT_URI)
                .queryParam("scope", "openid")
                .queryParam("state", "state-123")
                .queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                .queryParam("code_challenge_method", "S256"))
                .andExpect(status().isFound())
                .andReturn().getResponse();
    }

    // The federated login callback in a brand new session (the one that saved the request
    // is gone): only the cookie is left.
    private MockHttpServletResponse finishLoginInNewSession(Cookie saved) throws Exception {
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", "/authco/login/oauth2/code/google");
        callback.setServerPort(8087);
        callback.setContextPath("/authco");
        callback.setCookies(saved);
        MockHttpServletResponse response = new MockHttpServletResponse();
        loginSuccessHandler().onAuthenticationSuccess(callback, response,
                new TestingAuthenticationToken("someone", null, "ROLE_USER"));
        return response;
    }

    // The handler the real oauth2Login filter calls after a successful federated login.
    // Google cannot be called from a test, so the handler is exercised directly.
    private AuthenticationSuccessHandler loginSuccessHandler() {
        OAuth2LoginAuthenticationFilter loginFilter = securityFilterChains.stream()
                .flatMap(chain -> chain.getFilters().stream())
                .filter(OAuth2LoginAuthenticationFilter.class::isInstance)
                .map(OAuth2LoginAuthenticationFilter.class::cast)
                .findFirst()
                .orElseThrow();
        return (AuthenticationSuccessHandler) ReflectionTestUtils.getField(loginFilter, "successHandler");
    }

}
