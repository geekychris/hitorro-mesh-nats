package com.hitorro.mesh.nats;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class NatsSecurityPropertiesTest {

    @Test
    void defaultInstance_yieldsEmptySecurity() {
        assertThat(new NatsSecurityProperties().toSecurity().isEmpty()).isTrue();
    }

    @Test
    void allProperties_roundTripToRecord() {
        NatsSecurityProperties p = new NatsSecurityProperties();
        p.setUsername("u");
        p.setPassword("pw");
        p.setToken("tok");
        p.setCredentialsFile("/c.creds");
        p.setTls(true);
        p.setTrustStorePath("/ts");
        p.setTrustStorePassword("tsp");
        p.setTrustStoreType("JKS");
        p.setKeyStorePath("/ks");
        p.setKeyStorePassword("ksp");
        p.setKeyStoreType("PKCS12");

        NatsSecurity s = p.toSecurity();
        assertThat(s).isEqualTo(new NatsSecurity("u", "pw", "tok", "/c.creds", true,
                "/ts", "tsp", "JKS", "/ks", "ksp", "PKCS12"));
        assertThat(s.isEmpty()).isFalse();
        assertThat(p.getUsername()).isEqualTo("u");
        assertThat(p.isTls()).isTrue();
    }
}
