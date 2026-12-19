package dev.rael.access;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import static org.springframework.security.config.Customizer.withDefaults;

@SpringBootApplication
@RestController
public class Access {
    private final StringRedisTemplate cache;

    public Access(StringRedisTemplate cache) {
        this.cache = cache;
    }

    public static void main(String[] args) {
        SpringApplication.run(Access.class, args);
    }

    @Bean
    SecurityFilterChain routes(HttpSecurity http) throws Exception {
        return http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(c -> c.disable())
            .authorizeHttpRequests(a -> a
                .requestMatchers(HttpMethod.GET,"/health").permitAll()
                .requestMatchers(HttpMethod.GET,"/tenants/*/profile").hasAuthority("SCOPE_profile.read")
                .requestMatchers(HttpMethod.POST,"/logout-token").authenticated()
                .anyRequest().denyAll())
            .oauth2ResourceServer(o -> o.jwt(withDefaults())).build();
    }

    private String tokenKey(Jwt jwt) {
        if (jwt.getId() == null || jwt.getId().isBlank() || jwt.getExpiresAt() == null ||
                jwt.getSubject() == null || jwt.getSubject().isBlank() || !jwt.getExpiresAt().isAfter(Instant.now()))
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        return "revoked:"+jwt.getIssuer()+":"+jwt.getId();
    }

    @GetMapping("/health")
    public Map<String,String> health() {
        return Map.of("status","up");
    }

    @GetMapping("/tenants/{tenant}/profile")
    public Map<String,String> profile(@PathVariable String tenant, @AuthenticationPrincipal Jwt jwt) {
        if (!tenant.equals(jwt.getClaimAsString("tenant")))
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        if (!Boolean.FALSE.equals(cache.hasKey(tokenKey(jwt))))
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        return Map.of("tenant", tenant, "subject", jwt.getSubject());
    }

    @PostMapping("/logout-token")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@AuthenticationPrincipal Jwt jwt) {
        String key = tokenKey(jwt);
        long seconds = Math.max(1, jwt.getExpiresAt().getEpochSecond()-Instant.now().getEpochSecond()+1);
        cache.opsForValue().set(key,"1",Duration.ofSeconds(seconds));
    }
}
