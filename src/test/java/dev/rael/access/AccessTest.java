package dev.rael.access;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties={"OIDC_ISSUER=https://issuer.example","OIDC_AUDIENCE=app"})
@AutoConfigureMockMvc
class AccessTest {
    @Autowired MockMvc api;
    @MockitoBean JwtDecoder decoder;
    @MockitoBean StringRedisTemplate redis;

    @Test void checkTenantScopeAndRevocation() throws Exception {
        var auth = jwt().jwt(j -> j.subject("alice").issuer("https://issuer.example").claim("jti","42")
            .expiresAt(Instant.now().plusSeconds(60)).claim("tenant","blue").claim("scope","profile.read"));
        String path = "/tenants/blue/profile";
        api.perform(get(path)).andExpect(status().isUnauthorized());
        api.perform(get(path).with(jwt())).andExpect(status().isForbidden());
        api.perform(get("/tenants/red/profile").with(auth)).andExpect(status().isForbidden());
        api.perform(get(path).with(auth)).andExpect(status().isOk()).andExpect(jsonPath("$.subject").value("alice"));
        when(redis.hasKey("revoked:https://issuer.example:42")).thenReturn(true);
        api.perform(get(path).with(auth)).andExpect(status().isUnauthorized());
    }
}
