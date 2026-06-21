/**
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
package org.apache.activemq.apollo.filter;

import junit.framework.TestCase;

import java.io.File;
import java.io.FileWriter;

/**
 * Verifies that XXE (XML External Entity) attacks are blocked in XalanXPathEvaluator.
 *
 * GHSA-wmhw-hpwh-44pg: The DocumentBuilderFactory in evaluate(InputSource) was
 * previously created with no XXE protections (no disabling of external entities, no
 * disallow-doctype-decl). An attacker could send a crafted XML message body with
 * a DOCTYPE declaration referencing an external entity to read arbitrary files
 * from the server filesystem.
 *
 * The fix adds:
 *   factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
 *   factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
 *   factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
 *
 * Reproduction steps (before fix):
 *   1. Build the project without the fix applied.
 *   2. Run testXXEFileDisclosureIsBlocked — it would FAIL (entity was resolved).
 *   3. Run testDoctypeDeclarationsAreRejected — it would FAIL (DOCTYPE was allowed).
 *
 * Verification steps (after fix):
 *   1. Build the project with the fix applied.
 *   2. Run testXXEFileDisclosureIsBlocked — it PASSES (entity resolution is blocked).
 *   3. Run testDoctypeDeclarationsAreRejected — it PASSES (DOCTYPE is rejected).
 *   4. Run testValidXmlWithoutDoctypeStillWorks — it PASSES (normal XML still works).
 */
public class XalanXPathEvaluatorXXETest extends TestCase {

    private static final String SECRET_CONTENT = "LEAKED_SECRET_DATA_12345";
    private File secretFile;

    @Override
    protected void setUp() throws Exception {
        super.setUp();
        // Create a file simulating sensitive data on the server
        secretFile = File.createTempFile("xxe-secret-", ".txt");
        secretFile.deleteOnExit();
        FileWriter fw = new FileWriter(secretFile);
        fw.write(SECRET_CONTENT);
        fw.close();
    }

    @Override
    protected void tearDown() throws Exception {
        super.tearDown();
        if (secretFile != null && secretFile.exists()) {
            secretFile.delete();
        }
    }

    /**
     * Verifies that the XXE fix blocks external entity resolution.
     * An attacker-controlled XML body with an external entity reference
     * must NOT cause the parser to read a local file.
     *
     * Before fix: evaluate() returns true (entity resolved, file content leaked).
     * After fix: evaluate() returns false (DOCTYPE rejected, parsing fails safely).
     */
    public void testXXEFileDisclosureIsBlocked() throws Exception {
        String filePath = secretFile.getAbsolutePath();

        // Malicious XML payload: defines an external entity that reads a local file,
        // then includes it as the text content of the <data> element.
        String xxePayload =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
            "<!DOCTYPE foo [\n" +
            "  <!ENTITY xxe SYSTEM \"file://" + filePath + "\">\n" +
            "]>\n" +
            "<root><data>&xxe;</data></root>";

        // XPath that would match if the file content appeared in the document.
        String xpath = "//root/data[text()='" + SECRET_CONTENT + "']";

        XalanXPathEvaluator evaluator = new XalanXPathEvaluator(xpath);

        // Create a mock filterable message with the XXE payload as body
        MockFilterable message = new MockFilterable(xxePayload);
        boolean result = evaluator.evaluate(message);

        // After the fix, DOCTYPE declarations are rejected so the entity is never resolved.
        assertFalse(
            "XXE vulnerability is patched: external entity resolution must be blocked. " +
            "The DocumentBuilderFactory now disallows DOCTYPE declarations.",
            result
        );
    }

    /**
     * Verifies that DOCTYPE declarations (a prerequisite for XXE) are rejected.
     * Even internal entities within DOCTYPE must be blocked to prevent XXE attacks.
     *
     * Before fix: evaluate() returns true (DOCTYPE allowed, entity resolved).
     * After fix: evaluate() returns false (DOCTYPE rejected).
     */
    public void testDoctypeDeclarationsAreRejected() throws Exception {
        // An XML with an internal entity (no file read, but uses DOCTYPE)
        String xmlWithDoctype =
            "<?xml version=\"1.0\"?>\n" +
            "<!DOCTYPE foo [\n" +
            "  <!ENTITY greeting \"hello\">\n" +
            "]>\n" +
            "<root><msg>&greeting;</msg></root>";

        String xpath = "//root/msg[text()='hello']";
        XalanXPathEvaluator evaluator = new XalanXPathEvaluator(xpath);
        MockFilterable message = new MockFilterable(xmlWithDoctype);

        boolean result = evaluator.evaluate(message);
        assertFalse(
            "DOCTYPE declarations must be rejected to prevent XXE attacks. " +
            "The disallow-doctype-decl feature blocks all DOCTYPE usage.",
            result
        );
    }

    /**
     * Verifies that normal XML without DOCTYPE declarations still works correctly.
     * The fix must not break legitimate XPath evaluation on well-formed XML.
     */
    public void testValidXmlWithoutDoctypeStillWorks() throws Exception {
        String validXml = "<root><data>test-value</data></root>";
        String xpath = "//root/data[text()='test-value']";

        XalanXPathEvaluator evaluator = new XalanXPathEvaluator(xpath);
        MockFilterable message = new MockFilterable(validXml);

        boolean result = evaluator.evaluate(message);
        assertTrue(
            "Valid XML without DOCTYPE should still be parsed and evaluated correctly.",
            result
        );
    }

    /**
     * Minimal Filterable implementation for testing.
     */
    private static class MockFilterable implements Filterable {
        private final String body;

        MockFilterable(String body) {
            this.body = body;
        }

        @SuppressWarnings("unchecked")
        public <T> T getBodyAs(Class<T> type) throws FilterException {
            if (type == String.class) {
                return (T) body;
            }
            return null;
        }

        public Object getProperty(String name) {
            return null;
        }

        public Object getLocalConnectionId() {
            return null;
        }
    }
}
