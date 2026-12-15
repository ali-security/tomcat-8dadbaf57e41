/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;

import javax.servlet.ServletContextEvent;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.ClientEndpointConfig;
import javax.websocket.ContainerProvider;
import javax.websocket.DeploymentException;
import javax.websocket.HandshakeResponse;
import javax.websocket.OnMessage;
import javax.websocket.Session;
import javax.websocket.WebSocketContainer;
import javax.websocket.server.HandshakeRequest;
import javax.websocket.server.ServerContainer;
import javax.websocket.server.ServerEndpoint;
import javax.websocket.server.ServerEndpointConfig;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.AuthenticatorBase;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.websocket.TesterMessageCountClient.TesterProgrammaticEndpoint;
import org.apache.tomcat.websocket.server.WsContextListener;

/**
 * Regression tests for CVE-2026-42498. The WebSocket client stores the
 * generated {@code Authorization} header in the user properties of the client
 * end point configuration so that it can be replayed on the request that
 * follows the authentication challenge. Those credentials must be discarded as
 * soon as they have served that purpose. If they are not, the client presents
 * them to the target of any subsequent redirect and to any server it is later
 * asked to connect to with the same client end point configuration.
 */
public class TestAuthenticationLeak extends WebSocketBaseTest {

    private static final String USER = "Aladdin";
    private static final String PWD = "open sesame";
    private static final String ROLE = "role";

    private static final String PROTECTED_CONTEXT_PATH = "/protected";
    private static final String TARGET_CONTEXT_PATH = "/target";
    private static final String TARGET_ENDPOINT_PATH = "/echo";

    private static final String PROXY_USER = "proxy";
    private static final String PROXY_PWD = "proxy-pass";
    private static final String PROXIED_SERVER = "ws.invalid:8080";


    /**
     * The protected application redirects the client to an unrelated
     * application once the client has authenticated. The credentials must not
     * be presented to the target of that redirect.
     */
    @Test
    public void testAuthorizationHeaderNotSentToRedirectTarget() throws Exception {

        TargetConfigurator.reset();
        RedirectServlet.reset();

        Tomcat tomcat = getTomcatInstance();

        // Unrelated, unprotected application. It must never see the
        // credentials used for the protected application.
        Context target = tomcat.addContext(TARGET_CONTEXT_PATH, null);
        target.addApplicationListener(TargetConfig.class.getName());
        Tomcat.addServlet(target, "default", new DefaultServlet());
        target.addServletMappingDecoded("/", "default");

        // Protected application. Redirects to the unprotected application once
        // the client has authenticated.
        Context protectedContext = tomcat.addContext(PROTECTED_CONTEXT_PATH, null);
        Tomcat.addServlet(protectedContext, "redirect", new RedirectServlet());
        protectedContext.addServletMappingDecoded("/*", "redirect");
        configureBasicAuthentication(tomcat, protectedContext);

        tomcat.start();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
        Session wsSession = wsContainer.connectToServer(TesterProgrammaticEndpoint.class,
                clientEndpointConfig, new URI("ws://localhost:" + getPort() +
                        PROTECTED_CONTEXT_PATH + "/redirect"));

        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        // Confirm the test actually exercised the vulnerable code path. The
        // client has to have authenticated with the protected application and
        // the redirect has to have been followed.
        Assert.assertTrue("The protected application was never accessed with credentials",
                RedirectServlet.isAuthenticated());
        Assert.assertTrue("The redirect target was never reached",
                TargetConfigurator.isHandshakeSeen());

        // The exploit: pre-fix the credentials generated for the protected
        // application are replayed to the target of the redirect.
        Assert.assertNull("The Authorization header was leaked to the redirect target",
                TargetConfigurator.getAuthorization());
        Assert.assertNull("The Authorization header was retained in the user properties",
                clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    /**
     * Once the connection to the protected application has been successfully
     * upgraded the credentials must no longer be present in the user
     * properties. If they are, re-using the client end point configuration for
     * a connection to a different server presents that server with the
     * credentials.
     */
    @Test
    public void testAuthorizationHeaderNotRetainedAfterUpgrade() throws Exception {

        TargetConfigurator.reset();

        Tomcat tomcat = getTomcatInstance();

        // Unrelated, unprotected application. It must never see the
        // credentials used for the protected application.
        Context target = tomcat.addContext(TARGET_CONTEXT_PATH, null);
        target.addApplicationListener(TargetConfig.class.getName());
        Tomcat.addServlet(target, "default", new DefaultServlet());
        target.addServletMappingDecoded("/", "default");

        // Protected application hosting a WebSocket end point.
        Context protectedContext = tomcat.addContext(PROTECTED_CONTEXT_PATH, null);
        protectedContext.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(protectedContext, "default", new DefaultServlet());
        protectedContext.addServletMappingDecoded("/", "default");
        configureBasicAuthentication(tomcat, protectedContext);

        tomcat.start();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

        // Connect to the protected end point. This triggers the authentication
        // challenge and the credentials are generated.
        Session wsSession = wsContainer.connectToServer(TesterProgrammaticEndpoint.class,
                clientEndpointConfig, new URI("ws://localhost:" + getPort() +
                        PROTECTED_CONTEXT_PATH + TesterEchoServer.Config.PATH_BASIC));
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        // Re-use the same client end point configuration to connect to an
        // unrelated application. The exploit: pre-fix the retained credentials
        // are presented to it.
        Session wsSession2 = wsContainer.connectToServer(TesterProgrammaticEndpoint.class,
                clientEndpointConfig, new URI("ws://localhost:" + getPort() +
                        TARGET_CONTEXT_PATH + TARGET_ENDPOINT_PATH));
        Assert.assertTrue(wsSession2.isOpen());
        wsSession2.close();

        Assert.assertTrue("The unprotected application was never reached",
                TargetConfigurator.isHandshakeSeen());
        Assert.assertNull("The Authorization header was leaked to an unrelated application",
                TargetConfigurator.getAuthorization());
        Assert.assertNull("The Authorization header was retained in the user properties",
                clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    /**
     * The credentials for an HTTP proxy that uses DIGEST authentication must be
     * generated for the CONNECT request that the proxy challenged, and they
     * must be discarded once the tunnel has been established so they are not
     * retained in the user properties of the client end point configuration.
     */
    @Test
    public void testProxyDigestAuthentication() throws Exception {

        try (ServerSocket proxySocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            proxySocket.setSoTimeout(10000);
            final SocketAddress proxyAddress =
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), proxySocket.getLocalPort());

            TesterDigestProxy proxy = new TesterDigestProxy(proxySocket);
            Thread proxyThread = new Thread(proxy);
            proxyThread.setDaemon(true);
            proxyThread.start();

            ClientEndpointConfig clientEndpointConfig = ClientEndpointConfig.Builder.create().build();
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PWD);
            clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");

            ProxySelector originalProxySelector = ProxySelector.getDefault();
            ProxySelector.setDefault(new ProxySelector() {
                @Override
                public List<Proxy> select(URI uri) {
                    return Collections.singletonList(new Proxy(Proxy.Type.HTTP, proxyAddress));
                }

                @Override
                public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
                    // NO-OP
                }
            });
            try {
                WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();
                try {
                    wsContainer.connectToServer(TesterProgrammaticEndpoint.class, clientEndpointConfig,
                            new URI("ws://" + PROXIED_SERVER + TARGET_ENDPOINT_PATH));
                    Assert.fail("The proxy rejects the WebSocket upgrade so the connection should fail");
                } catch (DeploymentException expected) {
                    // Expected
                }
            } finally {
                ProxySelector.setDefault(originalProxySelector);
            }

            proxyThread.join(10000);
            if (proxy.getError() != null) {
                throw new AssertionError("Proxy failed", proxy.getError());
            }

            String proxyAuthorization = proxy.getProxyAuthorization();
            Assert.assertNotNull("The proxy was never presented with credentials", proxyAuthorization);
            // The digest must be for the CONNECT request that was challenged
            Assert.assertEquals(PROXIED_SERVER, TestAuthenticator.getDigestParameter(proxyAuthorization, "uri"));
            Assert.assertEquals(
                    TestAuthenticator.expectedDigestResponse(proxyAuthorization, "CONNECT", PROXY_USER, PROXY_PWD),
                    TestAuthenticator.getDigestParameter(proxyAuthorization, "response"));
            // The proxy credentials must not be retained once the tunnel exists
            Assert.assertNull("The Proxy-Authorization header was retained in the user properties",
                    clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));
        }
    }


    private ClientEndpointConfig createClientEndpointConfig() {
        ClientEndpointConfig clientEndpointConfig = ClientEndpointConfig.Builder.create().build();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);
        // Increase default timeout from 5s to 10s to try and reduce errors on
        // CI systems.
        clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");
        return clientEndpointConfig;
    }


    private void configureBasicAuthentication(Tomcat tomcat, Context ctx) {

        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/*");

        tomcat.addUser(USER, PWD);
        tomcat.addRole(USER, ROLE);

        SecurityConstraint sc = new SecurityConstraint();
        sc.addAuthRole(ROLE);
        sc.addCollection(collection);
        ctx.addConstraint(sc);

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);

        AuthenticatorBase basicAuthenticator = new org.apache.catalina.authenticator.BasicAuthenticator();
        ctx.getPipeline().addValve(basicAuthenticator);
    }


    /**
     * Servlet protected by BASIC authentication that redirects the (now
     * authenticated) client to an unrelated application.
     */
    public static class RedirectServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private static volatile boolean authenticated = false;

        public static void reset() {
            authenticated = false;
        }

        public static boolean isAuthenticated() {
            return authenticated;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            if (req.getHeader(Constants.AUTHORIZATION_HEADER_NAME) != null) {
                authenticated = true;
            }
            resp.sendRedirect(TARGET_CONTEXT_PATH + TARGET_ENDPOINT_PATH);
        }
    }


    public static class TargetConfig extends WsContextListener {

        @Override
        public void contextInitialized(ServletContextEvent sce) {
            super.contextInitialized(sce);
            ServerContainer sc = (ServerContainer) sce.getServletContext().getAttribute(
                    org.apache.tomcat.websocket.server.Constants.SERVER_CONTAINER_SERVLET_CONTEXT_ATTRIBUTE);
            try {
                sc.addEndpoint(TargetEndpoint.class);
            } catch (DeploymentException e) {
                throw new IllegalStateException(e);
            }
        }
    }


    @ServerEndpoint(value = TARGET_ENDPOINT_PATH, configurator = TargetConfigurator.class)
    public static class TargetEndpoint {

        @OnMessage
        public void echoTextMessage(Session session, String msg) {
            try {
                session.getBasicRemote().sendText(msg);
            } catch (IOException e) {
                try {
                    session.close();
                } catch (IOException e1) {
                    // Ignore
                }
            }
        }
    }


    /**
     * Records the {@code Authorization} header (if any) presented to the
     * unprotected application.
     */
    public static class TargetConfigurator extends ServerEndpointConfig.Configurator {

        private static volatile boolean handshakeSeen = false;
        private static volatile List<String> authorization = null;

        public static void reset() {
            handshakeSeen = false;
            authorization = null;
        }

        public static boolean isHandshakeSeen() {
            return handshakeSeen;
        }

        public static List<String> getAuthorization() {
            return authorization;
        }

        @Override
        public void modifyHandshake(ServerEndpointConfig sec, HandshakeRequest request,
                HandshakeResponse response) {
            authorization = request.getHeaders().get(Constants.AUTHORIZATION_HEADER_NAME);
            handshakeSeen = true;
            super.modifyHandshake(sec, request, response);
        }
    }


    /**
     * Minimal HTTP proxy that requires DIGEST authentication for the CONNECT
     * request. Once the tunnel has been established, it rejects the WebSocket
     * upgrade request sent through it.
     */
    private static class TesterDigestProxy implements Runnable {

        private final ServerSocket serverSocket;
        private volatile String proxyAuthorization = null;
        private volatile Throwable error = null;

        TesterDigestProxy(ServerSocket serverSocket) {
            this.serverSocket = serverSocket;
        }

        String getProxyAuthorization() {
            return proxyAuthorization;
        }

        Throwable getError() {
            return error;
        }

        @Override
        public void run() {
            try {
                // CONNECT without credentials. Request authentication.
                try (Socket socket = serverSocket.accept()) {
                    socket.setSoTimeout(10000);
                    readHeaders(socket.getInputStream());
                    write(socket, "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                            "Proxy-Authenticate: Digest realm=\"proxy\", nonce=\"abc123\", qop=\"auth\"\r\n" +
                            "Content-Length: 0\r\n" +
                            "Connection: close\r\n\r\n");
                }
                // CONNECT with credentials. Establish the tunnel and then reject
                // the WebSocket upgrade request sent through it.
                try (Socket socket = serverSocket.accept()) {
                    socket.setSoTimeout(10000);
                    String connectRequest = readHeaders(socket.getInputStream());
                    for (String line : connectRequest.split("\r\n")) {
                        int colon = line.indexOf(':');
                        if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(
                                Constants.PROXY_AUTHORIZATION_HEADER_NAME)) {
                            proxyAuthorization = line.substring(colon + 1).trim();
                        }
                    }
                    write(socket, "HTTP/1.1 200 Connection established\r\n\r\n");
                    readHeaders(socket.getInputStream());
                    write(socket, "HTTP/1.1 403 Forbidden\r\n" +
                            "Content-Length: 0\r\n" +
                            "Connection: close\r\n\r\n");
                }
            } catch (Throwable t) {
                error = t;
            }
        }

        private static String readHeaders(InputStream is) throws IOException {
            StringBuilder sb = new StringBuilder();
            int b;
            while ((b = is.read()) != -1) {
                sb.append((char) b);
                if (sb.length() >= 4 && sb.substring(sb.length() - 4).equals("\r\n\r\n")) {
                    break;
                }
            }
            return sb.toString();
        }

        private static void write(Socket socket, String response) throws IOException {
            OutputStream os = socket.getOutputStream();
            os.write(response.getBytes(StandardCharsets.ISO_8859_1));
            os.flush();
        }
    }
}
