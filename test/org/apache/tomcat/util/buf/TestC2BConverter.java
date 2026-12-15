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

import org.junit.Assert;
import org.junit.Test;

public class TestC2BConverter {

    @Test
    public void testRecycleWithEncoderResetFailure() throws Exception {
        C2BConverter conv = new C2BConverter(new TesterResetFailCharset());
        CharChunk cc = new CharChunk(32);
        ByteChunk bc = new ByteChunk(32);

        // First use ends with the first half of a surrogate pair
        cc.append(new char[] { 'A', '\uD83D' }, 0, 2);
        conv.convert(cc, bc);
        Assert.assertEquals("A", bc.toString());
        Assert.assertTrue(conv.isUndeflow());
        cc.recycle();
        bc.recycle();

        // A failure to reset the encoder must not prevent recycling
        conv.recycle();
        Assert.assertFalse(conv.isUndeflow());

        // The next use must not see any data from the previous use
        cc.append(new char[] { 'B', 'C' }, 0, 2);
        conv.convert(cc, bc);
        Assert.assertEquals("BC", bc.toString());
    }
}
