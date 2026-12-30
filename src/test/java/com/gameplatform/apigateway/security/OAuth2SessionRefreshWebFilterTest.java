package com.gameplatform.apigateway.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.ReactiveRedisTemplate;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.serializer.RedisSerializationContext;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.session.data.redis.ReactiveRedisSessionRepository;
import org.springframework.session.web.server.session.SpringSessionWebSessionStore;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.client.web.server.WebSessionServerOAuth2AuthorizedClientRepository;
import org.springframework.security.web.server.context.WebSessionServerSecurityContextRepository;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.server.ServerOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.WebSession;
import org.springframework.web.server.session.WebSessionStore;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OAuth2SessionRefreshWebFilterTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    private ReactiveOAuth2AuthorizedClientManager clientManager;
    private ServerOAuth2AuthorizedClientRepository clientRepository;
    private RedisRefreshLockService lockService;
    private ReactiveJwtDecoder jwtDecoder;
    private OAuth2SessionRefreshWebFilter filter;

    @BeforeEach
    void setUp() {
        clientManager = mock(ReactiveOAuth2AuthorizedClientManager.class);
        clientRepository = mock(ServerOAuth2AuthorizedClientRepository.class);
        lockService = mock(RedisRefreshLockService.class);
        jwtDecoder = mock(ReactiveJwtDecoder.class);
        when(lockService.isRefreshInProgress(anyString())).thenReturn(Mono.just(false));
        when(lockService.wasRecentlyRefreshed(anyString())).thenReturn(Mono.just(false));
        when(lockService.markRecentlyRefreshed(anyString(), any())).thenReturn(Mono.empty());
        filter = new OAuth2SessionRefreshWebFilter(
                clientManager,
                clientRepository,
                jwtDecoder,
                new KeycloakAuthoritiesExtractor(),
                lockService,
                Duration.ofSeconds(60),
                Duration.ofSeconds(30),
                Duration.ofSeconds(10),
                "GAME_SESSION",
                false,
                Clock.fixed(NOW, ZoneOffset.UTC)
        );
    }

    @Test
    void passesRequestThroughOnceWhenTokenDoesNotNeedRefresh() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient client = authorizedClient(NOW.plusSeconds(300));
        MockServerWebExchange exchange = exchange(authentication);
        AtomicInteger chainCalls = new AtomicInteger();
        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(client));

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(chainCalls).hasValue(1);
        verify(clientManager, never()).authorize(any());
        verify(lockService, never()).tryAcquire(anyString(), any());
    }

    @Test
    void doesNotRefreshWhilePreparingOrPerformingLogout() {
        OAuth2AuthenticationToken authentication = authentication();
        AtomicInteger chainCalls = new AtomicInteger();
        MockServerWebExchange csrfExchange = MockServerWebExchange.builder(
                        MockServerHttpRequest.get("/api/session/csrf"))
                .principal(authentication)
                .build();
        MockServerWebExchange logoutExchange = MockServerWebExchange.builder(
                        MockServerHttpRequest.post("/api/logout"))
                .principal(authentication)
                .build();

        filter.filter(csrfExchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();
        filter.filter(logoutExchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(chainCalls).hasValue(2);
        verify(clientRepository, never()).loadAuthorizedClient(anyString(), any(), any());
        verify(clientManager, never()).authorize(any());
    }

    @Test
    void returnsServiceUnavailableWhenPrincipalIsMissingDuringRefresh() {
        WebSession session = session("shared-session");
        MockServerWebExchange exchange = exchangeWithoutPrincipal(session);
        AtomicInteger chainCalls = new AtomicInteger();
        when(lockService.isRefreshInProgress("shared-session")).thenReturn(Mono.just(true));

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(exchange.getResponse().getHeaders().getFirst("Retry-After")).isEqualTo("1");
        assertThat(exchange.getResponse().getHeaders().getFirst("X-Auth-Refresh-Pending")).isEqualTo("true");
        assertThat(chainCalls).hasValue(0);
    }

    @Test
    void returnsServiceUnavailableWhenPrincipalIsMissingImmediatelyAfterRefresh() {
        WebSession session = session("shared-session");
        MockServerWebExchange exchange = exchangeWithoutPrincipal(session);
        AtomicInteger chainCalls = new AtomicInteger();
        when(lockService.wasRecentlyRefreshed("shared-session")).thenReturn(Mono.just(true));

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(exchange.getResponse().getHeaders().getFirst("X-Auth-Refresh-Pending")).isEqualTo("true");
        assertThat(chainCalls).hasValue(0);
    }

    @Test
    void passesRequestThroughWhenPrincipalIsMissingOutsideRefresh() {
        WebSession session = session("shared-session");
        MockServerWebExchange exchange = exchangeWithoutPrincipal(session);
        AtomicInteger chainCalls = new AtomicInteger();

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isNull();
        assertThat(chainCalls).hasValue(1);
    }

    @Test
    void doesNotInspectRefreshStateForAnonymousRequestWithoutSessionCookie() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/public/heroes").build()
        );
        AtomicInteger chainCalls = new AtomicInteger();

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(chainCalls).hasValue(1);
        verify(lockService, never()).isRefreshInProgress(anyString());
        verify(lockService, never()).wasRecentlyRefreshed(anyString());
    }

    @Test
    void propagatesDownstreamFailureWhenPrincipalIsMissingOutsideRefresh() {
        WebSession session = session("shared-session");
        MockServerWebExchange exchange = exchangeWithoutPrincipal(session);
        IllegalStateException downstreamFailure = new IllegalStateException("downstream failed");

        assertThatThrownBy(() -> filter.filter(exchange, ignored -> Mono.error(downstreamFailure)).block())
                .isSameAs(downstreamFailure);

        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void returnsServiceUnavailableWhenExpiredTokenIsLockedByAnotherRequest() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient client = authorizedClient(NOW.minusSeconds(1));
        MockServerWebExchange exchange = exchange(authentication);
        AtomicInteger chainCalls = new AtomicInteger();
        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(client));
        when(lockService.tryAcquire(anyString(), any())).thenReturn(Mono.empty());

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(exchange.getResponse().getHeaders().getFirst("Retry-After")).isEqualTo("1");
        assertThat(exchange.getResponse().getHeaders().getFirst("X-Auth-Refresh-Pending")).isEqualTo("true");
        assertThat(chainCalls).hasValue(0);
    }

    @Test
    void usesStillValidTokenWithoutWritingSessionWhenRefreshLockIsBusy() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient client = authorizedClient(NOW.plusSeconds(30));
        WebSession session = session("shared-session");
        MockServerWebExchange exchange = exchange(authentication, session);
        AtomicInteger chainCalls = new AtomicInteger();
        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(client));
        when(lockService.tryAcquire(anyString(), any())).thenReturn(Mono.empty());

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isNull();
        assertThat(chainCalls).hasValue(1);
        verify(clientManager, never()).authorize(any());
        verify(session, never()).changeSessionId();
        verify(session, never()).save();
    }

    @Test
    void allowsOnlyTheLockOwnerToRefreshAndPersistTheSession() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient currentClient = authorizedClient(NOW.minusSeconds(1));
        OAuth2AuthorizedClient refreshedClient = authorizedClient(NOW.plusSeconds(900));
        WebSession firstSession = session("shared-session");
        WebSession secondSession = session("shared-session");
        MockServerWebExchange firstExchange = exchange(authentication, firstSession);
        MockServerWebExchange secondExchange = exchange(authentication, secondSession);
        RedisRefreshLockService.RefreshLock lock = new RedisRefreshLockService.RefreshLock("lock", "owner");
        Sinks.One<OAuth2AuthorizedClient> refreshResult = Sinks.one();
        AtomicInteger chainCalls = new AtomicInteger();
        Jwt refreshedJwt = Jwt.withTokenValue("refreshed-access-token")
                .header("alg", "RS256")
                .subject("user-1")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(900))
                .claim("realm_access", Map.of("roles", List.of("admin")))
                .build();

        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(currentClient));
        when(lockService.tryAcquire(anyString(), any()))
                .thenReturn(Mono.just(lock), Mono.empty());
        when(lockService.release(lock)).thenReturn(Mono.empty());
        when(clientManager.authorize(any())).thenReturn(refreshResult.asMono());
        when(jwtDecoder.decode("access-token")).thenReturn(Mono.just(refreshedJwt));

        Mono<Void> firstRequest = filter.filter(firstExchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        });
        Mono<Void> secondRequest = filter.filter(secondExchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        });

        CompletableFuture<Void> requests = Mono.when(firstRequest, secondRequest).toFuture();
        refreshResult.tryEmitValue(refreshedClient);
        requests.join();

        assertThat(chainCalls).hasValue(1);
        assertThat(firstExchange.getResponse().getStatusCode()).isNull();
        assertThat(secondExchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(secondExchange.getResponse().getHeaders().getFirst("X-Auth-Refresh-Pending"))
                .isEqualTo("true");
        verify(clientManager, times(1)).authorize(any());
        verify(lockService, times(2)).tryAcquire(anyString(), any());
        verify(lockService, times(1)).release(lock);
        verify(clientRepository, never()).saveAuthorizedClient(any(), any(), any());
        verify(firstSession, never()).changeSessionId();
        verify(firstSession, times(1)).save();
        verify(secondSession, never()).save();
    }

    @Test
    void doesNotRefreshAStaleClientAgainAfterAnotherRequestCompletedRefresh() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient staleClient = authorizedClient(NOW.minusSeconds(1));
        OAuth2AuthorizedClient refreshedClient = authorizedClient(NOW.plusSeconds(900));
        WebSession firstSession = session("shared-session");
        WebSession secondSession = session("shared-session");
        MockServerWebExchange firstExchange = exchange(authentication, firstSession);
        MockServerWebExchange secondExchange = exchange(authentication, secondSession);
        RedisRefreshLockService.RefreshLock firstLock =
                new RedisRefreshLockService.RefreshLock("lock", "owner-1");
        RedisRefreshLockService.RefreshLock secondLock =
                new RedisRefreshLockService.RefreshLock("lock", "owner-2");
        AtomicInteger chainCalls = new AtomicInteger();
        Jwt refreshedJwt = Jwt.withTokenValue("refreshed-access-token")
                .header("alg", "RS256")
                .subject("user-1")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(900))
                .claim("realm_access", Map.of("roles", List.of("admin")))
                .build();

        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(staleClient));
        when(lockService.tryAcquire(anyString(), any()))
                .thenReturn(Mono.just(firstLock), Mono.just(secondLock));
        when(lockService.wasRecentlyRefreshed(anyString()))
                .thenReturn(Mono.just(false), Mono.just(true));
        when(lockService.release(firstLock)).thenReturn(Mono.empty());
        when(lockService.release(secondLock)).thenReturn(Mono.empty());
        when(clientManager.authorize(any())).thenReturn(Mono.just(refreshedClient));
        when(jwtDecoder.decode("access-token")).thenReturn(Mono.just(refreshedJwt));

        filter.filter(firstExchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();
        filter.filter(secondExchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(chainCalls).hasValue(1);
        assertThat(secondExchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(secondExchange.getResponse().getHeaders().getFirst("X-Auth-Refresh-Pending"))
                .isEqualTo("true");
        verify(clientManager, times(1)).authorize(any());
        verify(lockService, times(1)).markRecentlyRefreshed("shared-session", Duration.ofSeconds(30));
        verify(firstSession, times(1)).save();
        verify(secondSession, never()).save();
    }

    @Test
    void keepsSessionWhenAuthorizedClientIsTemporarilyMissingDuringRefresh() {
        OAuth2AuthenticationToken authentication = authentication();
        WebSession session = session("shared-session");
        MockServerWebExchange exchange = exchange(authentication, session);
        AtomicInteger chainCalls = new AtomicInteger();
        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.empty());
        when(lockService.isRefreshInProgress("shared-session")).thenReturn(Mono.just(true));

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(exchange.getResponse().getHeaders().getFirst("X-Auth-Refresh-Pending"))
                .isEqualTo("true");
        assertThat(chainCalls).hasValue(0);
        verify(clientRepository, never()).removeAuthorizedClient(anyString(), any(), any());
        verify(session, never()).invalidate();
    }

    @Test
    void doesNotRunTheRequestChainTwiceWhenDownstreamFailsAfterRefresh() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient currentClient = authorizedClient(NOW.minusSeconds(1));
        OAuth2AuthorizedClient refreshedClient = authorizedClient(NOW.plusSeconds(900));
        MockServerWebExchange exchange = exchange(authentication);
        RedisRefreshLockService.RefreshLock lock = new RedisRefreshLockService.RefreshLock("lock", "owner");
        AtomicInteger chainCalls = new AtomicInteger();
        IllegalStateException downstreamFailure = new IllegalStateException("downstream failed");
        Jwt refreshedJwt = Jwt.withTokenValue("refreshed-access-token")
                .header("alg", "RS256")
                .subject("user-1")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(900))
                .claim("realm_access", Map.of("roles", List.of("admin")))
                .build();

        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(currentClient));
        when(lockService.tryAcquire(anyString(), any())).thenReturn(Mono.just(lock));
        when(lockService.release(lock)).thenReturn(Mono.empty());
        when(clientManager.authorize(any())).thenReturn(Mono.just(refreshedClient));
        when(jwtDecoder.decode("access-token")).thenReturn(Mono.just(refreshedJwt));

        assertThatThrownBy(() -> filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.error(downstreamFailure);
        }).block()).isSameAs(downstreamFailure);

        assertThat(chainCalls).hasValue(1);
    }

    @Test
    void keepsSessionWhenRefreshFailsButAccessTokenIsStillValid() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient client = authorizedClient(NOW.plusSeconds(30));
        MockServerWebExchange exchange = exchange(authentication);
        AtomicInteger chainCalls = new AtomicInteger();
        RedisRefreshLockService.RefreshLock lock = new RedisRefreshLockService.RefreshLock("lock", "owner");
        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(client));
        when(lockService.tryAcquire(anyString(), any())).thenReturn(Mono.just(lock));
        when(lockService.release(lock)).thenReturn(Mono.empty());
        when(clientManager.authorize(any())).thenReturn(Mono.error(new IllegalStateException("Keycloak unavailable")));

        filter.filter(exchange, ignored -> {
            chainCalls.incrementAndGet();
            return Mono.empty();
        }).block();

        assertThat(exchange.getResponse().getStatusCode()).isNull();
        assertThat(chainCalls).hasValue(1);
    }

    @Test
    void invalidatesSessionWhenRefreshTokenIsRevoked() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient client = authorizedClient(NOW.minusSeconds(1));
        MockServerWebExchange exchange = exchange(authentication);
        RedisRefreshLockService.RefreshLock lock = new RedisRefreshLockService.RefreshLock("lock", "owner");
        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(client));
        when(clientRepository.removeAuthorizedClient(anyString(), any(), any())).thenReturn(Mono.empty());
        when(lockService.tryAcquire(anyString(), any())).thenReturn(Mono.just(lock));
        when(lockService.release(lock)).thenReturn(Mono.empty());
        when(clientManager.authorize(any())).thenReturn(Mono.error(
                new OAuth2AuthorizationException(new OAuth2Error("invalid_grant"))
        ));

        filter.filter(exchange, ignored -> Mono.empty()).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(exchange.getResponse().getCookies()).containsKeys("GAME_SESSION", "XSRF-TOKEN");
        assertThat(exchange.getSession().block().isStarted()).isFalse();
        verify(clientRepository).removeAuthorizedClient(anyString(), any(), any());
    }

    @Test
    void savesRefreshedRolesBeforeContinuingTheRequest() {
        OAuth2AuthenticationToken authentication = authentication();
        OAuth2AuthorizedClient currentClient = authorizedClient(NOW.plusSeconds(30));
        OAuth2AuthorizedClient refreshedClient = authorizedClient(NOW.plusSeconds(900));
        MockServerWebExchange exchange = exchange(authentication);
        RedisRefreshLockService.RefreshLock lock = new RedisRefreshLockService.RefreshLock("lock", "owner");
        AtomicReference<Authentication> routedAuthentication = new AtomicReference<>();
        Jwt refreshedJwt = Jwt.withTokenValue("refreshed-access-token")
                .header("alg", "RS256")
                .subject("user-1")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(900))
                .claim("realm_access", Map.of("roles", List.of("admin")))
                .build();

        when(clientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(anyString(), any(), any()))
                .thenReturn(Mono.just(currentClient));
        when(lockService.tryAcquire(anyString(), any())).thenReturn(Mono.just(lock));
        when(lockService.release(lock)).thenReturn(Mono.empty());
        when(clientManager.authorize(any())).thenReturn(Mono.just(refreshedClient));
        when(jwtDecoder.decode("access-token")).thenReturn(Mono.just(refreshedJwt));
        String originalId = exchange.getSession().block().getId();

        filter.filter(exchange, routedExchange -> routedExchange.getPrincipal()
                .cast(Authentication.class)
                .doOnNext(routedAuthentication::set)
                .then()).block();

        assertThat(routedAuthentication.get().getAuthorities())
                .extracting(authority -> authority.getAuthority())
                .contains("ROLE_admin")
                .doesNotContain("ROLE_user");
        verify(clientRepository, never()).saveAuthorizedClient(any(), any(), any());
        assertThat(exchange.getSession().block().getId()).isEqualTo(originalId);
        assertThat(new WebSessionServerSecurityContextRepository().load(exchange).block().getAuthentication())
                .isSameAs(routedAuthentication.get());
        verify(lockService).release(lock);
    }

    @Test
    @EnabledIfSystemProperty(named = "test.redis.port", matches = "[0-9]+")
    void parallelRequestCanSaveAfterRefreshAndOriginalCookieStillLoadsUpdatedClient() {
        var connection = new LettuceConnectionFactory("127.0.0.1", Integer.getInteger("test.redis.port"));
        connection.afterPropertiesSet();
        try {
            var serialization = RedisSerializationContext.<String, Object>newSerializationContext(RedisSerializer.java())
                    .key(RedisSerializer.string()).hashKey(RedisSerializer.string()).build();
            var repository = new ReactiveRedisSessionRepository(new ReactiveRedisTemplate<>(connection, serialization));
            repository.setDefaultMaxInactiveInterval(Duration.ofMinutes(2));
            var store = new SpringSessionWebSessionStore<>(repository);
            var contexts = new WebSessionServerSecurityContextRepository();
            var clients = new WebSessionServerOAuth2AuthorizedClientRepository();
            var locks = new RedisRefreshLockService(new ReactiveStringRedisTemplate(connection));
            var auth = authentication();
            WebSession login = store.createWebSession().block();
            String beforeLogin = login.getId();
            var initial = exchange(auth, login);
            contexts.save(initial, new SecurityContextImpl(auth)).block();
            assertThat(login.getId()).isNotEqualTo(beforeLogin);
            clients.saveAuthorizedClient(authorizedClient(NOW.minusSeconds(1)), auth, initial).block();
            login.save().block();
            String cookie = login.getId();
            when(jwtDecoder.decode("access-token")).thenReturn(Mono.just(Jwt.withTokenValue("access-token")
                    .header("alg", "RS256").subject("user-1")
                    .claim("realm_access", Map.of("roles", List.of("admin"))).build()));
            for (int cycle = 0; cycle < 3; cycle++) {
                Instant now = NOW.plusSeconds(cycle * 901L);
                var refresh = new OAuth2SessionRefreshWebFilter(clientManager, clients, jwtDecoder,
                        new KeycloakAuthoritiesExtractor(), locks, Duration.ofSeconds(60),
                        Duration.ofSeconds(30), Duration.ofSeconds(10), "GAME_SESSION", false,
                        Clock.fixed(now, ZoneOffset.UTC));
                var owner = exchange(auth, store.retrieveSession(cookie).block());
                var parallel = loadParallelRequests(store, cookie);
                var updated = authorizedClient(now.plusSeconds(900));
                when(clientManager.authorize(any())).thenReturn(
                        Mono.defer(() -> clients.saveAuthorizedClient(updated, auth, owner).thenReturn(updated)));

                refresh.filter(owner, request -> Mono.empty()).block();
                assertThat(owner.getResponse().getStatusCode()).isNull();
                Flux.fromIterable(parallel).flatMap(WebSession::save).then().block();
                WebSession persisted = store.retrieveSession(cookie).block();
                assertThat(persisted).isNotNull();
                var next = exchange(auth, persisted);
                assertThat(contexts.load(next).block().getAuthentication().getAuthorities())
                        .extracting(a -> a.getAuthority()).contains("ROLE_admin");
                assertThat(clients.loadAuthorizedClient("keycloak", auth, next).block().getAccessToken().getExpiresAt())
                        .isEqualTo(now.plusSeconds(900));
                // Simulate expiry of the short-lived marker between simulated 15-minute cycles.
                new ReactiveStringRedisTemplate(connection).delete("game:gateway:recent-refresh:" + cookie).block();
            }
            verify(clientManager, times(3)).authorize(any());
            store.removeSession(cookie).block();
        } finally {
            connection.destroy();
        }
    }

    private List<WebSession> loadParallelRequests(WebSessionStore store, String cookie) {
        var sessions = Flux.range(0, 12).flatMap(i -> store.retrieveSession(cookie)).collectList().block();
        assertThat(sessions).hasSize(12);
        return sessions;
    }

    private MockServerWebExchange exchange(OAuth2AuthenticationToken authentication) {
        return MockServerWebExchange.builder(MockServerHttpRequest.get("/api/v1/profile/me"))
                .principal(authentication)
                .build();
    }

    private MockServerWebExchange exchange(
            OAuth2AuthenticationToken authentication,
            WebSession session
    ) {
        return MockServerWebExchange.builder(MockServerHttpRequest.get("/api/v1/profile/me"))
                .session(session)
                .principal(authentication)
                .build();
    }

    private MockServerWebExchange exchangeWithoutPrincipal(WebSession session) {
        return MockServerWebExchange.builder(MockServerHttpRequest.get("/api/session")
                        .cookie(new HttpCookie("GAME_SESSION", session.getId())))
                .session(session)
                .build();
    }

    private WebSession session(String id) {
        WebSession session = mock(WebSession.class);
        when(session.getId()).thenReturn(id);
        when(session.save()).thenReturn(Mono.empty());
        return session;
    }

    private OAuth2AuthenticationToken authentication() {
        DefaultOAuth2User principal = new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("ROLE_user")),
                Map.of("sub", "user-1"),
                "sub"
        );
        return new OAuth2AuthenticationToken(principal, principal.getAuthorities(), "keycloak");
    }

    private OAuth2AuthorizedClient authorizedClient(Instant expiresAt) {
        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                "access-token",
                NOW.minusSeconds(60),
                expiresAt,
                Set.of("openid")
        );
        return new OAuth2AuthorizedClient(clientRegistration(), "user-1", accessToken);
    }

    private ClientRegistration clientRegistration() {
        return ClientRegistration.withRegistrationId("keycloak")
                .clientId("game-gateway")
                .clientSecret("secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .authorizationUri("http://localhost/authorize")
                .tokenUri("http://localhost/token")
                .jwkSetUri("http://localhost/certs")
                .userInfoUri("http://localhost/userinfo")
                .userNameAttributeName("sub")
                .clientName("Keycloak")
                .build();
    }
}
