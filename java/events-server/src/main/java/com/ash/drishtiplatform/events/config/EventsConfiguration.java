/*
 * Drishti Events · signals between the applications of one person or one group.
 *
 * Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>.
 * All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 *
 * This file is the confidential and proprietary property of Ashutosh Sinha.
 * Unauthorised copying, use, modification, distribution or disclosure of this
 * file, via any medium, is strictly prohibited except with the express prior
 * written permission of the copyright holder.
 *
 * See the LICENSE file in the root of this repository for the full terms.
 */
package com.ash.drishtiplatform.events.config;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.websocket.DeploymentException;
import jakarta.websocket.server.ServerContainer;
import jakarta.websocket.server.ServerEndpointConfig;

import org.apache.catalina.connector.Connector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletListenerRegistrationBean;
import org.springframework.context.SmartLifecycle;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.ash.drishtiplatform.events.Version;
import com.ash.drishtiplatform.events.admin.AdminAuth;
import com.ash.drishtiplatform.events.admin.Tail;
import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.channel.ChannelStore;
import com.ash.drishtiplatform.events.health.EventsMetrics;
import com.ash.drishtiplatform.events.health.Health;
import com.ash.drishtiplatform.events.health.HealthCheck;
import com.ash.drishtiplatform.events.health.HealthService;
import com.ash.drishtiplatform.events.person.Switches;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.rules.Rules;
import com.ash.drishtiplatform.events.security.KeyAttempts;
import com.ash.drishtiplatform.events.security.OidcTokens;
import com.ash.drishtiplatform.events.security.Registry;
import com.ash.drishtiplatform.events.security.TicketService;
import com.ash.drishtiplatform.events.security.TokenVerifier;
import com.ash.drishtiplatform.events.transport.Broker;
import com.ash.drishtiplatform.events.transport.EventsEndpoint;
import com.ash.drishtiplatform.events.transport.HandshakeConfigurator;

import io.micrometer.core.instrument.MeterRegistry;

/** Wires the server: paths, security, channels, the broker, the two ports, the WebSocket endpoint and the housekeeping. */
@Configuration
@EnableConfigurationProperties(EventsProperties.class)
public class EventsConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(EventsConfiguration.class);

    /** @return the clock (ms) */
    @Bean
    public LongSupplier eventsClock() {
        return System::currentTimeMillis;
    }

    /**
     * The data folder, checked and created; fails the start with words when missing or relative.
     * @param props settings
     * @return the absolute data folder
     * @throws IOException when it cannot be created
     */
    @Bean
    public Path eventsDataDir(EventsProperties props) throws IOException {
        if (props.dataDir().isBlank() || !Path.of(props.dataDir()).isAbsolute()) {
            throw new IllegalStateException("drishti.events.data-dir must be an absolute path (now '" + props.dataDir() + "'); "
                    + "set it in config/application.yaml or DRISHTI_EVENTS_DATADIR");
        }
        if (!props.rulesFile().isBlank() && !Path.of(props.rulesFile()).isAbsolute()) {
            throw new IllegalStateException("drishti.events.rules-file must be an absolute path (now '" + props.rulesFile() + "')");
        }
        Path dir = Path.of(props.dataDir()).normalize();
        Files.createDirectories(dir);
        LOG.info("Drishti Events {}: data folder {}, rules file {}, public port {}, admin port {} on {}", Version.VALUE, dir,
                props.rulesFile().isBlank() ? "(none)" : props.rulesFile(), props.publicListener().port(), props.admin().port(), props.admin().address());
        return dir;
    }

    /** @param dir the data folder @param clock ms @return the audit trail */
    @Bean
    public Audit audit(Path eventsDataDir, LongSupplier clock) {
        return new Audit(eventsDataDir.resolve("audit"), clock);
    }

    /** @param props settings @param clock ms @return the rules, loaded */
    @Bean
    public Rules rules(EventsProperties props, LongSupplier clock) {
        Rules r = new Rules(props.rulesFile().isBlank() ? null : Path.of(props.rulesFile()), clock);
        String err = r.reload();
        if (err != null) {
            LOG.warn("rules: {}", err);
        } else {
            LOG.info("rules: {} loaded from {}", r.current().rules().size(), r.file());
        }
        return r;
    }

    /** @param props settings @param env the environment @return apps and services */
    @Bean
    public Registry registry(EventsProperties props, Environment env) {
        for (EventsProperties.App a : props.apps()) {
            if (a.requireIdToken() && !props.oidc().enabled()) {
                throw new IllegalStateException("drishti.events.apps[" + a.id() + "].require-id-token needs drishti.events.oidc.enabled");
            }
        }
        Registry r = new Registry(props.apps(), props.services(), env::getProperty);
        r.notes().forEach(n -> LOG.warn("{}", n));
        return r;
    }

    /** @param props settings @param env the environment @param clock ms @return the ticket service */
    @Bean
    public TicketService ticketService(EventsProperties props, Environment env, LongSupplier clock) {
        String secret = env.getProperty(props.tickets().secretEnv());
        TicketService t = new TicketService(secret == null || secret.isBlank() ? null : secret, props.tickets().ttlSeconds() * 1000L, clock);
        if (props.tickets().enabled() && t.generatedSecret()) {
            LOG.info("tickets: the variable {} is not set; a secret was generated for this run", props.tickets().secretEnv());
        }
        return t;
    }

    /** @param props settings @param tickets tickets @param clock ms @return the token checks */
    @Bean
    public TokenVerifier tokenVerifier(EventsProperties props, TicketService tickets, LongSupplier clock) {
        OidcTokens oidc = props.oidc().enabled() ? new OidcTokens(props.oidc(), props.allowInsecure(), clock) : null;
        return new TokenVerifier(oidc, tickets, props.tickets().enabled());
    }

    /** @param props settings @param dir data folder @param clock ms @return the people's switches */
    @Bean
    public Switches switches(EventsProperties props, Path eventsDataDir, LongSupplier clock) {
        return new Switches(props.switches(), eventsDataDir.resolve("switches"), clock);
    }

    /** @param props settings @return the channels of this run (a new epoch) */
    @Bean
    public ChannelStore channelStore(EventsProperties props) {
        String epoch = "e" + Long.toString(System.currentTimeMillis(), 36) + UUID.randomUUID().toString().substring(0, 4);
        return new ChannelStore(epoch, props.delivery().ringSize(), props.delivery().ringMs(), props.limits().retainedPerChannel());
    }

    /** @param props settings @return the live tail */
    @Bean
    public Tail tail(EventsProperties props) {
        return new Tail(props.admin().tailSize());
    }

    /** @param registry the meter registry @return the metrics */
    @Bean
    public EventsMetrics eventsMetrics(MeterRegistry registry) {
        return new EventsMetrics(registry);
    }

    /** @return the broker */
    @Bean
    public Broker broker(EventsProperties props, ChannelStore channels, Rules rules, TokenVerifier tokens, Registry registry, Switches switches, Audit audit,
            EventsMetrics metrics, Tail tail, LongSupplier clock) {
        Broker b = new Broker(props, channels, rules, tokens, registry, switches, audit, metrics, tail, clock);
        metrics.gauge("drishti.events.connections", "open connections", () -> b.connections().size());
        for (EventsProperties.App a : props.apps()) {
            metrics.gauge("drishti.events.connections.app", "open connections of an application",
                    () -> b.connections().stream().filter(c -> a.id().equals(c.app())).count(), "app", a.id());
        }
        metrics.gauge("drishti.events.channels", "channels", () -> channels.all().size());
        metrics.gauge("drishti.events.retained", "retained values", () -> channels.all().stream().mapToInt(c -> c.retainedAll().size()).sum());
        metrics.gauge("drishti.events.queue.depth", "frames waiting over all connections",
                () -> b.connections().stream().mapToInt(com.ash.drishtiplatform.events.transport.Connection::queued).sum());
        return b;
    }

    /** @return every component's health */
    @Bean
    public HealthService healthService(Broker broker, Rules rules, TokenVerifier tokens, Audit audit, Switches switches, Registry registry, LongSupplier clock,
            EventsProperties props) {
        HealthCheck rulesHealth = check("rules", () -> {
            long now = clock.getAsLong();
            if (rules.current().rules().isEmpty()) {
                return Health.degraded(rules.lastError() != null ? rules.lastError() : "the rules file has no rules: every topic is refused", now);
            }
            String words = rules.current().rules().size() + " rules from " + rules.file();
            return rules.lastError() == null ? Health.up(words, now) : Health.degraded(words + "; the last reload failed: " + rules.lastError(), now);
        });
        HealthCheck tokenHealth = check("tokens", () -> {
            long now = clock.getAsLong();
            String tickets = props.tickets().enabled() ? "tickets on" : "tickets off";
            if (tokens.oidc() == null) {
                return Health.up("OIDC off; " + tickets, now);
            }
            OidcTokens j = tokens.oidc();
            if (j.loadedAt() == 0) {
                return j.lastError() == null ? Health.up("OIDC on, keys not read yet; " + tickets, now)
                        : Health.degraded("OIDC keys cannot be read: " + j.lastError() + "; " + tickets, now);
            }
            String words = "OIDC on (RS256), " + j.size() + " keys, read " + (now - j.loadedAt()) / 1000 + " s ago; " + tickets;
            return j.lastError() == null ? Health.up(words, now) : Health.degraded(words + "; last refresh failed: " + j.lastError(), now);
        });
        HealthCheck channelHealth = check("channels", () -> Health.up(broker.channels().all().size() + " channels, epoch " + broker.channels().epoch()
                + ", " + broker.dedupeSize() + " publish ids remembered", clock.getAsLong()));
        HealthCheck switchHealth = check("switches", () -> switches.lastError() == null
                ? Health.up(switches.size() + " people have chosen", clock.getAsLong()) : Health.degraded(switches.lastError(), clock.getAsLong()));
        HealthCheck appHealth = check("applications", () -> registry.notes().isEmpty()
                ? Health.up(registry.apps().size() + " applications registered", clock.getAsLong())
                : Health.degraded(String.join("; ", registry.notes()), clock.getAsLong()));
        return new HealthService(List.of(broker, broker.fanoutHealth(), tokenHealth, rulesHealth, channelHealth, switchHealth, appHealth, audit));
    }

    private static HealthCheck check(String name, java.util.function.Supplier<Health> f) {
        return new HealthCheck() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public Health health() {
                return f.get();
            }
        };
    }

    /** @return admin sign-in */
    @Bean
    public AdminAuth adminAuth(EventsProperties props, Environment env, TokenVerifier tokens, LongSupplier clock) {
        String key = env.getProperty(props.admin().keyEnv());
        if (key == null || key.isBlank()) {
            LOG.info("admin: the variable {} is not set; key sign-in is off", props.admin().keyEnv());
        }
        return new AdminAuth(props.admin(), key, tokens, props.oidc().enabled(), clock);
    }

    /** @return the handshake checks */
    @Bean
    public HandshakeConfigurator handshakeConfigurator(Broker broker, Registry registry, EventsProperties props, Audit audit, EventsMetrics metrics,
            KeyAttempts attempts) {
        return new HandshakeConfigurator(broker, registry, props, audit, metrics, attempts);
    }

    /** @return the listening ports */
    @Bean
    public Ports ports() {
        return new Ports();
    }

    /** @param props settings @param clock ms @return wrong keys per address */
    @Bean
    public KeyAttempts keyAttempts(EventsProperties props, LongSupplier clock) {
        return new KeyAttempts(props.limits().keyFailures(), props.limits().keyFailureWindowSeconds() * 1000L, clock);
    }

    /** @param props settings @return the port filter, first of the filters (and before the WebSocket upgrade); the side is chosen by {@link PortGuard} */
    @Bean
    public FilterRegistrationBean<PortFilter> portFilter(EventsProperties props) {
        FilterRegistrationBean<PortFilter> f = new FilterRegistrationBean<>(
                new PortFilter(props.limits().bodyBytes(), new ClientAddress(props.trustedProxies())));
        f.setOrder(Ordered.HIGHEST_PRECEDENCE);
        f.addUrlPatterns("/*");
        return f;
    }

    /** @return the two ports, the base path */
    @Bean
    public WebServerFactoryCustomizer<TomcatServletWebServerFactory> eventsPorts(EventsProperties props, Ports ports) {
        return factory -> {
            factory.setPort(props.publicListener().port());
            try {
                factory.setAddress(InetAddress.getByName(props.publicListener().address()));
            } catch (UnknownHostException e) {
                throw new IllegalStateException("drishti.events.public.address: " + e.getMessage(), e);
            }
            if (!props.basePath().isBlank()) {
                factory.setContextPath(props.basePath().endsWith("/") ? props.basePath().substring(0, props.basePath().length() - 1) : props.basePath());
            }
            Connector admin = new Connector(TomcatServletWebServerFactory.DEFAULT_PROTOCOL);
            admin.setPort(props.admin().port());
            admin.setProperty("address", props.admin().address());
            factory.addAdditionalTomcatConnectors(admin);
            ports.adminConnector(admin);
            factory.addContextValves(new PortGuard(ports, props.limits().bodyBytes()));
        };
    }

    /** @return the WebSocket endpoint at /events, registered once the container's WebSocket support is up */
    @Bean
    public ServletListenerRegistrationBean<ServletContextListener> eventsEndpoint(HandshakeConfigurator configurator) {
        return new ServletListenerRegistrationBean<>(new ServletContextListener() {
            @Override
            public void contextInitialized(ServletContextEvent e) {
                ServerContainer sc = (ServerContainer) e.getServletContext().getAttribute(ServerContainer.class.getName());
                if (sc == null) {
                    throw new IllegalStateException("the servlet container has no WebSocket support");
                }
                try {
                    sc.addEndpoint(ServerEndpointConfig.Builder.create(EventsEndpoint.class, "/events").subprotocols(List.of(Frames.SUBPROTOCOL))
                            .configurator(configurator).build());
                } catch (DeploymentException ex) {
                    throw new IllegalStateException("cannot register /events: " + ex.getMessage(), ex);
                }
            }
        });
    }

    /** @param registry apps @return CORS for the switches API and the Server-Sent Events transport: registered origins only */
    @Bean
    public WebMvcConfigurer eventsCors(Registry registry) {
        String[] origins = registry.apps().stream().flatMap(a -> a.origins().stream()).toArray(String[]::new);
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry r) {
                if (origins.length > 0) {
                    r.addMapping("/api/v1/me/**").allowedOrigins(origins).allowedMethods("GET", "PUT").allowedHeaders("Authorization", "Content-Type")
                            .allowCredentials(false).maxAge(600);
                    r.addMapping("/events/stream").allowedOrigins(origins).allowedMethods("POST")
                            .allowedHeaders("Authorization", "Content-Type", "Accept", "Last-Event-ID").allowCredentials(false).maxAge(600);
                    r.addMapping("/events/send").allowedOrigins(origins).allowedMethods("POST")
                            .allowedHeaders("Authorization", "Content-Type", "Events-Session").allowCredentials(false).maxAge(600);
                }
            }
        };
    }

    /** @return the housekeeping (every second and every ten seconds) and the planned stop */
    @Bean
    public SmartLifecycle eventsHousekeeping(Broker broker) {
        return new SmartLifecycle() {
            private ScheduledExecutorService timer;

            @Override
            public void start() {
                timer = Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().name("events-housekeeping").factory());
                timer.scheduleWithFixedDelay(() -> run(broker::tick), 1, 1, TimeUnit.SECONDS);
                timer.scheduleWithFixedDelay(() -> run(broker::sweep), 10, 10, TimeUnit.SECONDS);
            }

            private void run(Runnable r) {
                try {
                    r.run();
                } catch (RuntimeException e) {
                    LOG.warn("housekeeping: {}", e.toString());
                }
            }

            @Override
            public void stop() {
                broker.shutdown();
                try {
                    Thread.sleep(300);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                timer.shutdownNow();
            }

            @Override
            public boolean isRunning() {
                return timer != null && !timer.isShutdown();
            }

            @Override
            public int getPhase() {
                return Integer.MAX_VALUE - 10;
            }
        };
    }
}
