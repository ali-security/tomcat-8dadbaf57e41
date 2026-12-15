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
package org.apache.coyote.http2;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;

import org.junit.Assert;
import org.junit.Test;

/**
 * Checks that, while waiting for the client preface SETTINGS frame, a frame with a connection level error is rejected
 * with a ConnectionException rather than being masked by the less serious "unexpected frame type" StreamException.
 */
public class TestHttp2ParserValidateFrame {

    private static final int MAX_FRAME_SIZE = 16 * 1024;

    private static Http2Parser createParser() {
        InvocationHandler handler = (proxy, method, args) -> {
            if ("getMaxFrameSize".equals(method.getName())) {
                return Integer.valueOf(MAX_FRAME_SIZE);
            }
            Class<?> returnType = method.getReturnType();
            if (returnType == boolean.class) {
                return Boolean.FALSE;
            }
            if (returnType == int.class) {
                return Integer.valueOf(0);
            }
            return null;
        };
        Http2Parser.Input input = (Http2Parser.Input) Proxy.newProxyInstance(Http2Parser.class.getClassLoader(),
                new Class<?>[] { Http2Parser.Input.class }, handler);
        Http2Parser.Output output = (Http2Parser.Output) Proxy.newProxyInstance(Http2Parser.class.getClassLoader(),
                new Class<?>[] { Http2Parser.Output.class }, handler);
        return new Http2Parser("test", input, output);
    }


    @Test
    public void testOversizedUnexpectedFrameIsConnectionError() throws Exception {
        doTestConnectionException(FrameType.HEADERS, 1, MAX_FRAME_SIZE + 1);
    }


    @Test
    public void testHugeUnexpectedFrameIsConnectionError() throws Exception {
        doTestConnectionException(FrameType.DATA, 1, 1024 * 1024);
    }


    @Test
    public void testUnexpectedFrameOnWrongStreamIsConnectionError() throws Exception {
        // PING is only valid on stream 0
        doTestConnectionException(FrameType.PING, 3, 8);
    }


    @Test
    public void testUnexpectedFrameWithBadSizeIsConnectionError() throws Exception {
        // PING payload must be 8 bytes
        doTestConnectionException(FrameType.PING, 0, 9);
    }


    @Test
    public void testUnexpectedValidFrameIsStreamError() throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, FrameType.HEADERS, 1, 0, 10);
            Assert.fail("Expected a StreamException");
        } catch (StreamException se) {
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, se.getError());
        }
    }


    private void doTestConnectionException(FrameType frameType, int streamId, int payloadSize) throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, frameType, streamId, 0, payloadSize);
            Assert.fail("Expected a ConnectionException");
        } catch (ConnectionException ce) {
            // Expected
        } catch (StreamException se) {
            Assert.fail("Connection level error was masked by a StreamException: " + se.getMessage());
        }
    }
}
