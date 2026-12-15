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
package org.apache.coyote.http2;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

public class TestHttp2ConnectionTimeouts extends Http2TestBase {

    @Test
    public void testConnectionTimeout() throws Exception {

        // Reduce default timeouts so test completes sooner
        enableHttp2(200, false, 5000, 5000, 10000, 5000, 5000);
        configureAndStartWebApplication();
        openClientConnection(false);
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        // Wait for timeout - should receive GoAway frame
        handleGoAwayResponse(1, Http2Error.NO_ERROR);
    }


    @Test
    public void testConnectionTimeoutAfterHeaderCountExceeded() throws Exception {
        doTestConnectionTimeoutAfterHeaderLimitExceeded(true);
    }


    @Test
    public void testConnectionTimeoutAfterHeaderSizeExceeded() throws Exception {
        doTestConnectionTimeoutAfterHeaderLimitExceeded(false);
    }


    /*
     * A stream that is reset because the request headers exceed the configured limits must not corrupt the count of
     * active streams. If it does, the connection is left with an infinite timeout once it becomes idle and is never
     * closed.
     */
    private void doTestConnectionTimeoutAfterHeaderLimitExceeded(boolean exceedCount) throws Exception {

        // Reduce default timeouts so test completes sooner
        enableHttp2(200, false, 5000, 5000, 5000, 5000, 5000);
        http2Protocol.setMaxHeaderCount(10);
        http2Protocol.setMaxHeaderSize(2048);
        configureAndStartWebApplication();
        openClientConnection(false);
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        // Request with excessive headers
        List<Header> headers = new ArrayList<>();
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "http"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", "localhost:" + getPort()));
        if (exceedCount) {
            for (int i = 0; i < 20; i++) {
                headers.add(new Header("x-tomcattest" + i, "value"));
            }
        } else {
            char[] value = new char[1024];
            Arrays.fill(value, 'a');
            for (int i = 0; i < 3; i++) {
                headers.add(new Header("x-tomcattest" + i, new String(value)));
            }
        }

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(8192);
        buildGetRequest(frameHeader, headersPayload, null, headers, 3);
        writeFrame(frameHeader, headersPayload);

        // Stream reset
        parser.readFrame();
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
        output.clearTrace();

        // Valid request on the same connection
        sendSimpleGetRequest(5);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(5), output.getTrace());
        output.clearTrace();

        // No streams are active. Wait for timeout - should receive GoAway frame
        handleGoAwayResponse(5, Http2Error.NO_ERROR);
    }
}
