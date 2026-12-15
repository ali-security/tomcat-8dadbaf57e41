/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.HexUtils;

/**
 * Tests for the WebSocket client {@link Authenticator} implementations. Covers
 * the requirement that the request method is incorporated into the DIGEST
 * response as well as the requirement that the change is backwards compatible
 * with existing {@link Authenticator} implementations.
 */
public class TestAuthenticator {

    private static final String USER = "user";
    private static final String PWD = "password";

    private static final Pattern DIGEST_PARAMETER =
            Pattern.compile("(\\w+)\\s*=\\s*(?:\"([^\"]*)\"|([^,\\s]*))");


    /**
     * A third-party {@link Authenticator} that only implements the original
     * five argument {@code getAuthorization} method. It must continue to work
     * unchanged - in particular it must not be forced to implement the newer
     * six argument method, and the container must be able to invoke it through
     * that newer method.
     */
    private static class LegacyAuthenticator extends Authenticator {

        @Override
        public String getAuthorization(String requestUri, String authenticateHeader, String userName,
                String userPassword, String userRealm) throws AuthenticationException {
            return "legacy " + requestUri;
        }

        @Override
        public String getSchemeName() {
            return "legacy";
        }
    }


    @Test
    public void testLegacyAuthenticatorViaNewMethod() throws Exception {
        Authenticator auth = new LegacyAuthenticator();
        // The six argument overload must delegate to the legacy five argument
        // implementation rather than requiring it to be overridden. If the six
        // argument method had been made abstract this class would not compile.
        Assert.assertEquals("legacy /path",
                auth.getAuthorization("GET", "/path", "Legacy realm=\"test\"", USER, PWD, null));
    }


    @Test
    public void testBasicAuthenticatorIgnoresMethod() throws Exception {
        Authenticator auth = new BasicAuthenticator();
        String challenge = "Basic realm=\"test\"";
        String viaNew = auth.getAuthorization("GET", "/path", challenge, USER, PWD, null);
        String viaOld = auth.getAuthorization("/path", challenge, USER, PWD, null);
        // Basic authentication does not depend on the request method so both
        // entry points must produce the same header.
        Assert.assertEquals(viaOld, viaNew);
        Assert.assertTrue(viaNew.contains("Basic "));
    }


    @Test
    public void testDigestAuthenticatorThreadsMethod() throws Exception {
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        // The six argument method (which threads the request method into the
        // digest) must produce a valid Digest header for the requested URI.
        String viaNew = new DigestAuthenticator().getAuthorization("POST", "/path", challenge, USER, PWD, null);
        Assert.assertTrue(viaNew.startsWith("Digest "));
        Assert.assertTrue(viaNew.contains("uri=\"/path\""));
        Assert.assertEquals(expectedDigestResponse(viaNew, "POST", USER, PWD), getDigestParameter(viaNew, "response"));
        // The five argument method must still work (it delegates to the six
        // argument method with the GET request method).
        String viaOld = new DigestAuthenticator().getAuthorization("/path", challenge, USER, PWD, null);
        Assert.assertTrue(viaOld.startsWith("Digest "));
        Assert.assertTrue(viaOld.contains("uri=\"/path\""));
        Assert.assertEquals(expectedDigestResponse(viaOld, "GET", USER, PWD), getDigestParameter(viaOld, "response"));
    }


    @Test
    public void testDigestAuthenticatorConnectMethod() throws Exception {
        // Proxy authentication is performed for the CONNECT request. A digest
        // calculated with any other method (e.g. GET) is not valid for the
        // CONNECT request.
        String challenge = "Digest realm=\"proxy\",nonce=\"abc123\",qop=\"auth\"";
        String header = new DigestAuthenticator().getAuthorization("CONNECT", "localhost:8080", challenge, USER, PWD,
                null);
        Assert.assertEquals("localhost:8080", getDigestParameter(header, "uri"));
        Assert.assertEquals(expectedDigestResponse(header, "CONNECT", USER, PWD),
                getDigestParameter(header, "response"));
        Assert.assertNotEquals(expectedDigestResponse(header, "GET", USER, PWD),
                getDigestParameter(header, "response"));
    }


    @Test
    public void testDigestAuthenticatorOmitsNullOpaque() throws Exception {
        Authenticator auth = new DigestAuthenticator();
        // No opaque in the challenge: the generated header must omit the opaque
        // field rather than emitting the literal string "null".
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        String header = auth.getAuthorization("GET", "/path", challenge, USER, PWD, null);
        Assert.assertFalse(header.contains("opaque"));
    }


    static String getDigestParameter(String authorizationHeader, String name) {
        Matcher m = DIGEST_PARAMETER.matcher(authorizationHeader.substring("Digest ".length()));
        while (m.find()) {
            if (name.equals(m.group(1))) {
                return m.group(2) != null ? m.group(2) : m.group(3);
            }
        }
        return null;
    }


    /*
     * Independent implementation of the RFC 2617 request digest for the MD5
     * algorithm and the auth qop.
     */
    static String expectedDigestResponse(String authorizationHeader, String method, String userName,
            String password) throws Exception {
        String realm = getDigestParameter(authorizationHeader, "realm");
        String nonce = getDigestParameter(authorizationHeader, "nonce");
        String uri = getDigestParameter(authorizationHeader, "uri");
        String nc = getDigestParameter(authorizationHeader, "nc");
        String cnonce = getDigestParameter(authorizationHeader, "cnonce");
        String qop = getDigestParameter(authorizationHeader, "qop");

        String ha1 = md5(userName + ":" + realm + ":" + password);
        String ha2 = md5(method + ":" + uri);
        return md5(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2);
    }


    private static String md5(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
