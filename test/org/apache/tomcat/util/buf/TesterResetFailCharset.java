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
package org.apache.tomcat.util.buf;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;

/**
 * A UTF-8 based character set where resetting the decoder or the encoder
 * always fails. Used to test that a failure during recycling does not leave
 * state from one request to be seen by the next.
 */
public class TesterResetFailCharset extends Charset {

    public TesterResetFailCharset() {
        super("x-tomcat-tester-reset-fail", new String[0]);
    }


    @Override
    public boolean contains(Charset cs) {
        return StandardCharsets.UTF_8.contains(cs);
    }


    @Override
    public CharsetDecoder newDecoder() {
        return new ResetFailDecoder(this);
    }


    @Override
    public CharsetEncoder newEncoder() {
        return new ResetFailEncoder(this);
    }


    private static class ResetFailDecoder extends CharsetDecoder {

        private final CharsetDecoder delegate = StandardCharsets.UTF_8.newDecoder();

        ResetFailDecoder(Charset cs) {
            super(cs, 1.0f, 1.0f);
        }

        @Override
        protected CoderResult decodeLoop(ByteBuffer in, CharBuffer out) {
            return delegate.decode(in, out, false);
        }

        @Override
        protected void implReset() {
            throw new IllegalStateException("Decoder reset failure");
        }
    }


    private static class ResetFailEncoder extends CharsetEncoder {

        private final CharsetEncoder delegate = StandardCharsets.UTF_8.newEncoder();

        ResetFailEncoder(Charset cs) {
            super(cs, 1.1f, 3.0f);
        }

        @Override
        protected CoderResult encodeLoop(CharBuffer in, ByteBuffer out) {
            return delegate.encode(in, out, false);
        }

        @Override
        protected void implReset() {
            throw new IllegalStateException("Encoder reset failure");
        }
    }
}
