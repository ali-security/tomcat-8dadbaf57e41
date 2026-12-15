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
package org.apache.catalina.connector;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.RandomAccessFile;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.Part;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests the size tracking performed for multipart requests.
 * <p>
 * The equivalent size of every non-file part used to be accumulated in a 32-bit
 * counter. Since the size of a part is a 64-bit value, a sufficiently large
 * upload made that counter wrap around to a negative value which then silently
 * passed the <code>maxPostSize</code> check, so the limit could be bypassed.
 * Parts were also published to the application before their size had been
 * validated, which exposed the over sized part even when the limit was
 * enforced.
 */
public class TestRequestPostSizeOverflow extends TomcatBaseTest {

    private static final String CRLF = "\r\n";

    private static final String BOUNDARY = "TomcatMultipartBoundary";

    /*
     * Larger than Integer.MAX_VALUE so that the size of the part wraps a 32-bit
     * accumulator around to a negative value.
     */
    private static final long OVER_SIZED_PART = Integer.MAX_VALUE + 1024L;

    /*
     * Small, but above the file size threshold used below so that the part is
     * written to disk rather than kept in memory.
     */
    private static final int UPLOADED_PART_SIZE = 2048;

    /**
     * The accumulator used to track the multipart post size must be 64-bit and
     * must refuse to wrap around.
     * <p>
     * A part large enough to wrap a 32-bit accumulator cannot be uploaded by a
     * unit test, so a small part is uploaded and the temporary file that backs
     * it is then extended - which creates a sparse file and therefore uses no
     * disk space - while the parser is blocked waiting for the remainder of the
     * request. The size of a part that has been written to disk is the length
     * of that file, which is exactly the value the size tracking in
     * Request.parseParts() consumes.
     */
    @Test
    public void testPostSizeAccumulationDoesNotWrap() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        File uploadDir = new File(getTemporaryDirectory(), "test-post-size-overflow");
        Assert.assertTrue(uploadDir.mkdirs());
        addDeleteOnTearDown(uploadDir);

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "parts", new PartsServlet());
        // No FileUpload level limits so that it is the connector's maxPostSize
        // that has to reject the request. The file size threshold of one byte
        // ensures that every part is written to disk.
        w.setMultipartConfigElement(new MultipartConfigElement(uploadDir.getAbsolutePath(), -1, -1, 1));
        ctx.addServletMappingDecoded("/parts", "parts");

        tomcat.getConnector().setMaxPostSize(1024);
        tomcat.start();

        StringBuilder start = new StringBuilder();
        start.append("--").append(BOUNDARY).append(CRLF);
        // No file name so the part counts towards the post size
        start.append("Content-Disposition: form-data; name=\"p\"").append(CRLF);
        start.append(CRLF);
        for (int i = 0; i < UPLOADED_PART_SIZE; i++) {
            start.append('x');
        }
        start.append(CRLF);
        // The delimiter and the headers of the second part complete the first
        // part, so its temporary file is closed - and hence final - while the
        // parser waits for the body of the second part.
        start.append("--").append(BOUNDARY).append(CRLF);
        start.append("Content-Disposition: form-data; name=\"q\"").append(CRLF);
        start.append(CRLF);

        byte[] bodyStart = start.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] bodyEnd = ("y" + CRLF + "--" + BOUNDARY + "--" + CRLF).getBytes(StandardCharsets.ISO_8859_1);

        String response;
        try (Socket socket = new Socket("localhost", getPort())) {
            socket.setSoTimeout(60000);

            StringBuilder head = new StringBuilder();
            head.append("POST /parts HTTP/1.1").append(CRLF);
            head.append("Host: localhost:").append(getPort()).append(CRLF);
            head.append("Connection: close").append(CRLF);
            head.append("Content-Type: multipart/form-data; boundary=").append(BOUNDARY).append(CRLF);
            head.append("Content-Length: ").append(bodyStart.length + bodyEnd.length).append(CRLF);
            head.append(CRLF);

            OutputStream os = socket.getOutputStream();
            os.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
            os.write(bodyStart);
            os.flush();

            inflateUploadedPart(uploadDir);

            os.write(bodyEnd);
            os.flush();

            response = readResponse(socket);
        }

        // With a 32-bit accumulator the limit was not applied to the over sized
        // part at all and the request failed later, when the part was converted
        // to a parameter value, with a NegativeArraySizeException that the
        // container reported as a 500.
        Assert.assertTrue(response, response.startsWith("HTTP/1.1 200"));
        Assert.assertTrue(response, response.contains("getParts=IllegalStateException"));
        Assert.assertTrue(response, response.contains("published=0"));
    }

    /**
     * A part that on its own exceeds maxPostSize must not be published to the
     * application.
     */
    @Test
    public void testOverSizedPartIsNotExposed() throws Exception {
        // The equivalent size of the part is 2 (name) + 1 + 64 (value) + 1
        String body = doMultipartRequest(30, new int[] { 64 });

        Assert.assertTrue(body, body.contains("getParts=IllegalStateException"));
        Assert.assertEquals(body, "published=0", getPublished(body));
    }

    /**
     * The part that exceeds the limit must not be published even where an
     * earlier part was within maxPostSize. Since a failed multi-part request is
     * now cleaned up as soon as the failure is known, the earlier part is not
     * left on the request either.
     */
    @Test
    public void testNoPartsAreExposedWhenALaterPartExceedsTheLimit() throws Exception {
        // The equivalent sizes are 2 + 1 + 4 + 1 == 8 and 2 + 1 + 64 + 1 == 68
        String body = doMultipartRequest(30, new int[] { 4, 64 });

        Assert.assertTrue(body, body.contains("getParts=IllegalStateException"));
        Assert.assertEquals(body, "published=0", getPublished(body));
    }

    /**
     * Parts within maxPostSize must still be visible to the application once
     * they have been validated.
     */
    @Test
    public void testPartsWithinTheLimitAreExposed() throws Exception {
        String body = doMultipartRequest(1000, new int[] { 4, 8 });

        Assert.assertTrue(body, body.contains("getParts=2"));
        Assert.assertEquals(body, "published=2", getPublished(body));
    }

    private String doMultipartRequest(int maxPostSize, int[] valueLengths) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "parts", new PartsServlet());
        // No FileUpload level limits so that it is the connector's maxPostSize
        // that trips. The threshold keeps the parts in memory.
        w.setMultipartConfigElement(new MultipartConfigElement("", -1, -1, 1024 * 1024));
        ctx.addServletMappingDecoded("/parts", "parts");

        tomcat.getConnector().setMaxPostSize(maxPostSize);
        tomcat.start();

        Map<String,List<String>> reqHead = new HashMap<>();
        reqHead.put("Content-Type",
                Collections.singletonList("multipart/form-data; boundary=" + BOUNDARY));

        ByteChunk out = new ByteChunk();
        int rc = postUrl(buildBody(valueLengths), "http://localhost:" + getPort() + "/parts", out,
                reqHead, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        return out.toString();
    }

    private static String getPublished(String body) {
        for (String line : body.split("\n")) {
            if (line.trim().startsWith("published=")) {
                return line.trim();
            }
        }
        return "published=<not reported>";
    }

    private static byte[] buildBody(int[] valueLengths) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < valueLengths.length; i++) {
            sb.append("--").append(BOUNDARY).append(CRLF);
            // A two byte part name and no file name so that the part counts
            // towards the post size.
            sb.append("Content-Disposition: form-data; name=\"p").append(i).append('\"');
            sb.append(CRLF).append(CRLF);
            for (int j = 0; j < valueLengths[i]; j++) {
                sb.append('x');
            }
            sb.append(CRLF);
        }
        sb.append("--").append(BOUNDARY).append("--").append(CRLF);

        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    /*
     * Extends the temporary file that backs the part that has just been
     * uploaded so that FileUpload reports a size for it that does not fit in a
     * signed 32-bit int.
     */
    private static void inflateUploadedPart(File uploadDir) throws Exception {
        File tempFile = null;
        // The temporary file is complete once it has reached the uploaded size
        for (int i = 0; i < 1200 && tempFile == null; i++) {
            File[] files = uploadDir.listFiles();
            if (files != null) {
                for (File file : files) {
                    if (file.length() >= UPLOADED_PART_SIZE) {
                        tempFile = file;
                        break;
                    }
                }
            }
            if (tempFile == null) {
                Thread.sleep(50);
            }
        }
        Assert.assertNotNull("No part was written to " + uploadDir.getAbsolutePath(), tempFile);

        try (RandomAccessFile raf = new RandomAccessFile(tempFile, "rw")) {
            // Extending a file does not allocate disk space for the extension
            raf.setLength(OVER_SIZED_PART);
        }
        Assert.assertEquals(OVER_SIZED_PART, tempFile.length());
    }

    private static String readResponse(Socket socket) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        InputStream is = socket.getInputStream();
        byte[] buffer = new byte[1024];
        int read = is.read(buffer);
        while (read > 0) {
            baos.write(buffer, 0, read);
            read = is.read(buffer);
        }
        return new String(baos.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static class PartsServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");

            PrintWriter out = resp.getWriter();

            try {
                out.println("getParts=" + req.getParts().size());
            } catch (IllegalStateException ise) {
                out.println("getParts=IllegalStateException");
            }

            // The parts that parseParts() published on the internal request. An
            // over sized part must never appear here, whether or not the
            // application goes on to call getParts().
            Collection<Part> published = ((RequestFacade) req).request.parts;
            out.println("published=" +
                    (published == null ? "null" : Integer.toString(published.size())));
        }
    }
}
