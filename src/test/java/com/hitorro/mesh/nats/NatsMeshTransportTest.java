package com.hitorro.mesh.nats;

import com.hitorro.mesh.MeshTransport;
import io.nats.client.Connection;
import io.nats.client.Dispatcher;
import io.nats.client.Message;
import io.nats.client.MessageHandler;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Offline tests: a java.lang.reflect.Proxy stands in for the NATS Connection. */
class NatsMeshTransportTest {

    private final List<String> calls = new ArrayList<>();
    private final List<Object[]> publishes = new ArrayList<>();
    private MessageHandler handler;
    private Dispatcher dispatcher;
    private Dispatcher closedDispatcher;

    private Connection fakeConnection() {
        dispatcher = (Dispatcher) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{Dispatcher.class}, (proxy, m, args) -> {
                    if (m.getName().equals("subscribe") && args.length == 1) {
                        calls.add("subscribe:" + args[0]);
                        return proxy;
                    }
                    return null;
                });
        return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{Connection.class}, (proxy, m, args) -> {
                    switch (m.getName()) {
                        case "publish" -> publishes.add(args);
                        case "createDispatcher" -> { handler = (MessageHandler) args[0]; return dispatcher; }
                        case "closeDispatcher" -> closedDispatcher = (Dispatcher) args[0];
                        case "close" -> calls.add("close");
                        default -> { }
                    }
                    return null;
                });
    }

    private static Message messageWith(byte[] data) {
        return (Message) Proxy.newProxyInstance(NatsMeshTransportTest.class.getClassLoader(),
                new Class<?>[]{Message.class}, (p, m, a) -> m.getName().equals("getData") ? data : null);
    }

    @Test
    void publish_forwardsSubjectAndPayload() {
        NatsMeshTransport t = new NatsMeshTransport(fakeConnection());
        byte[] payload = {1, 2, 3};
        t.publish("mesh.agent.task.a1", payload);
        assertThat(publishes).hasSize(1);
        assertThat(publishes.get(0)[0]).isEqualTo("mesh.agent.task.a1");
        assertThat(publishes.get(0)[1]).isSameAs(payload);
    }

    @Test
    void subscribe_registersWildcardAndDeliversPayloadToConsumer() throws Exception {
        NatsMeshTransport t = new NatsMeshTransport(fakeConnection());
        List<byte[]> got = new ArrayList<>();
        t.subscribe("mesh.agent.>", got::add);
        assertThat(calls).containsExactly("subscribe:mesh.agent.>");

        handler.onMessage(messageWith(new byte[]{9, 8}));
        assertThat(got).hasSize(1);
        assertThat(got.get(0)).containsExactly(9, 8);
    }

    @Test
    void subscriptionClose_closesItsDispatcher() throws Exception {
        NatsMeshTransport t = new NatsMeshTransport(fakeConnection());
        MeshTransport.Subscription sub = t.subscribe("x", b -> { });
        assertThat(closedDispatcher).isNull();
        sub.close();
        assertThat(closedDispatcher).isSameAs(dispatcher);
    }

    @Test
    void close_doesNotCloseCallerOwnedConnection() {
        NatsMeshTransport t = new NatsMeshTransport(fakeConnection());
        t.close();
        assertThat(calls).doesNotContain("close");
    }

    @Test
    void openUrl_unreachableServer_throwsMentioningUrl() {
        String url = "nats://127.0.0.1:1";
        assertThatThrownBy(() -> NatsMeshTransport.openUrl(url))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining(url);
    }
}
