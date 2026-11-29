package io.approov.service.volley;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;

import com.android.volley.Request;
import com.android.volley.toolbox.HttpResponse;
import com.criticalblue.approovsdk.Approov;

import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

public class ApproovHurlStackContractTest {

    private static final class RecordingHurlStack extends ApproovHurlStack {
        private Request<?> capturedRequest;
        private Map<String, String> capturedHeaders;

        @Override
        protected HttpResponse executeNetworkRequest(Request<?> request, Map<String, String> headers) {
            capturedRequest = request;
            capturedHeaders = headers == null ? null : new LinkedHashMap<>(headers);
            return mock(HttpResponse.class);
        }
    }

    private static final class RecordingMutator implements ApproovServiceMutator {
        private final boolean allowProceed;
        private final String extraHeaderValue;
        private final Approov.TokenFetchStatus forceFalseStatus;
        private ApproovRequestMutations capturedChanges;

        RecordingMutator(boolean allowProceed, String extraHeaderValue) {
            this(allowProceed, extraHeaderValue, null);
        }

        RecordingMutator(boolean allowProceed, String extraHeaderValue, Approov.TokenFetchStatus forceFalseStatus) {
            this.allowProceed = allowProceed;
            this.extraHeaderValue = extraHeaderValue;
            this.forceFalseStatus = forceFalseStatus;
        }

        @Override
        public boolean handleRequestFetchTokenResult(Approov.TokenFetchResult approovResults, String url)
                throws ApproovException {
            if (forceFalseStatus != null && approovResults.getStatus() == forceFalseStatus) {
                return false;
            }
            if (approovResults.getStatus() == Approov.TokenFetchStatus.NO_APPROOV_SERVICE) {
                if (!allowProceed) {
                    throw new ApproovNetworkException("custom block");
                }
                return false;
            }
            return ApproovServiceMutator.super.handleRequestFetchTokenResult(approovResults, url);
        }

        @Override
        public Map<String, String> handleRequestProcessedHeaders(Request<?> request, Map<String, String> headers,
                ApproovRequestMutations changes) {
            capturedChanges = changes;
            if (extraHeaderValue == null) {
                return headers;
            }
            Map<String, String> mutated = new LinkedHashMap<>(headers);
            mutated.put("X-Mutated", extraHeaderValue);
            return mutated;
        }
    }

    // lists api.example.com as an Approov API domain, a key of the SDK pin set, so that a token fetch failure
    // for it is decided by the mutator rather than sent untouched
    private static void listApiHost(MockedStatic<Approov> approov) {
        approov.when(() -> Approov.getPins("public-key-sha256")).thenReturn(
                java.util.Collections.singletonMap("api.example.com", java.util.Collections.<String>emptyList()));
    }

    @Before
    public void setUp() {
        ApproovTestSupport.resetApproovServiceState();
    }

    @After
    public void tearDown() {
        ApproovService.setServiceMutator(ApproovServiceMutator.DEFAULT);
        ApproovTestSupport.resetApproovServiceState();
    }

    @Test
    public void hurlStackAddsApproovTokenTraceIdAndMutatorChangesOnSuccess() throws Exception {
        try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
            ApproovTestSupport.initializeApproovService(approov);
            listApiHost(approov);
            ApproovService.setTokenHeader("Approov-Token", "Bearer ");
            RecordingMutator mutator = new RecordingMutator(true, "yes");
            ApproovService.setServiceMutator(mutator);
            RecordingHurlStack stack = new RecordingHurlStack();

            Approov.TokenFetchResult successResult = ApproovTestSupport.tokenResult(
                    Approov.TokenFetchStatus.SUCCESS,
                    "jwt-token",
                    "",
                    "trace-123",
                    false);
            approov.when(() -> Approov.fetchApproovTokenAndWait("https://api.example.com/reply"))
                    .thenReturn(successResult);

            stack.executeRequest(ApproovTestSupport.request("https://api.example.com/reply"), new LinkedHashMap<>());

            assertNotNull(stack.capturedRequest);
            assertEquals("Bearer jwt-token", stack.capturedHeaders.get("Approov-Token"));
            assertEquals("trace-123", stack.capturedHeaders.get("Approov-TraceID"));
            assertEquals("yes", stack.capturedHeaders.get("X-Mutated"));
            assertNotNull(mutator.capturedChanges);
            assertEquals("Approov-Token", mutator.capturedChanges.getTokenHeaderKey());
            assertEquals("Approov-TraceID", mutator.capturedChanges.getTraceIDHeaderKey());
            assertNull(mutator.capturedChanges.getAddedHeaderKeys());
        }
    }

    @Test
    public void hurlStackUsesFetchStatusWhenSdkReturnsEmptyTokenAndFallbackEnabled() throws Exception {
        try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
            ApproovTestSupport.initializeApproovService(approov);
            listApiHost(approov);
            ApproovService.setUseApproovStatusIfNoToken(true);
            RecordingHurlStack stack = new RecordingHurlStack();

            Approov.TokenFetchResult emptySuccessResult = ApproovTestSupport.tokenResult(
                    Approov.TokenFetchStatus.SUCCESS,
                    "",
                    "",
                    "",
                    false);
            approov.when(() -> Approov.fetchApproovTokenAndWait("https://api.example.com/reply"))
                    .thenReturn(emptySuccessResult);

            stack.executeRequest(ApproovTestSupport.request("https://api.example.com/reply"), new LinkedHashMap<>());

            assertEquals("SUCCESS", stack.capturedHeaders.get("Approov-Token"));
        }
    }

    @Test
    public void hurlStackCanDisableTraceIdHeaderEvenWhenTheSdkProvidesOne() throws Exception {
        try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
            ApproovTestSupport.initializeApproovService(approov);
            listApiHost(approov);
            ApproovService.setTraceIDHeader(null);
            RecordingHurlStack stack = new RecordingHurlStack();

            Approov.TokenFetchResult successResult = ApproovTestSupport.tokenResult(
                    Approov.TokenFetchStatus.SUCCESS,
                    "jwt-token",
                    "",
                    "trace-123",
                    false);
            approov.when(() -> Approov.fetchApproovTokenAndWait("https://api.example.com/reply"))
                    .thenReturn(successResult);

            stack.executeRequest(ApproovTestSupport.request("https://api.example.com/reply"), new LinkedHashMap<>());

            assertEquals("jwt-token", stack.capturedHeaders.get("Approov-Token"));
            assertFalse(stack.capturedHeaders.containsKey("Approov-TraceID"));
        }
    }

    @Test
    public void aBadUrlRequestThatProceedsGoesOutAsTheAppWroteIt() throws Exception {
        String url = "http://api.example.com/reply?key=api-key-placeholder";
        for (boolean useStatus : new boolean[] {false, true}) {
            try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
                ApproovTestSupport.initializeApproovService(approov);
                listApiHost(approov);
                MessageSigningSupport.sdkSignsWithBoth(approov);
                ApproovService.setUseApproovStatusIfNoToken(useStatus);
                ApproovService.addSubstitutionHeader("X-Secret", null);
                ApproovService.addSubstitutionQueryParam("key");
                ApproovService.setServiceMutator(
                        ApproovDefaultMessageSigning.combined(ApproovServiceMutator.ALWAYS_PROCEED));
                RecordingHurlStack stack = new RecordingHurlStack();

                // a cleartext URL is BAD_URL for the SDK, here with a trace ID
                Approov.TokenFetchResult result = ApproovTestSupport.tokenResult(
                        Approov.TokenFetchStatus.BAD_URL, "", "", "trace-b", false);
                approov.when(() -> Approov.fetchApproovTokenAndWait(url)).thenReturn(result);

                Map<String, String> appHeaders = new LinkedHashMap<>();
                appHeaders.put("X-Secret", "api-key-placeholder");
                appHeaders.put("X-App", "app-value");
                stack.executeRequest(ApproovTestSupport.request(Request.Method.GET, url, appHeaders, null, null),
                        new LinkedHashMap<>());

                String what = "useApproovStatusIfNoToken " + useStatus;
                assertEquals(what, url, stack.capturedRequest.getUrl());
                assertEquals(what, appHeaders, stack.capturedHeaders);
                approov.verify(() -> Approov.fetchSecureStringAndWait(
                        org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any()),
                        org.mockito.Mockito.never());
            }
            ApproovTestSupport.resetApproovServiceState();
        }
    }

    @Test
    public void aBadUrlRequestIsStillFailedByCloseFailure() throws Exception {
        String url = "http://api.example.com/reply";
        try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
            ApproovTestSupport.initializeApproovService(approov);
            listApiHost(approov);
            ApproovService.setServiceMutator(ApproovServiceMutator.CLOSE_FAILURE);
            RecordingHurlStack stack = new RecordingHurlStack();
            Approov.TokenFetchResult result = ApproovTestSupport.tokenResult(
                    Approov.TokenFetchStatus.BAD_URL, "", "", "trace-b", false);
            approov.when(() -> Approov.fetchApproovTokenAndWait(url)).thenReturn(result);

            ApproovFetchStatusException error = assertThrows(ApproovFetchStatusException.class,
                    () -> stack.executeRequest(ApproovTestSupport.request(url), new LinkedHashMap<>()));

            assertEquals(Approov.TokenFetchStatus.BAD_URL, error.getTokenFetchStatus());
            assertNull(stack.capturedRequest);
        }
    }

    @Test
    public void anHttpsFailureThatProceedsKeepsItsTokenHeaderEvidence() throws Exception {
        String url = "https://api.example.com/reply";
        try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
            ApproovTestSupport.initializeApproovService(approov);
            listApiHost(approov);
            ApproovService.setUseApproovStatusIfNoToken(true);
            ApproovService.setServiceMutator(ApproovServiceMutator.ALWAYS_PROCEED);
            RecordingHurlStack stack = new RecordingHurlStack();
            Approov.TokenFetchResult result = ApproovTestSupport.tokenResult(
                    Approov.TokenFetchStatus.INTERNAL_ERROR, "", "", "trace-i", false);
            approov.when(() -> Approov.fetchApproovTokenAndWait(url)).thenReturn(result);

            stack.executeRequest(ApproovTestSupport.request(url), new LinkedHashMap<>());

            assertEquals("INTERNAL_ERROR", stack.capturedHeaders.get("Approov-Token"));
            assertEquals("trace-i", stack.capturedHeaders.get("Approov-TraceID"));
        }
    }

    @Test
    public void customMutatorCanBlockNoApproovServiceRequests() throws Exception {
        try (MockedStatic<Approov> approov = mockStatic(Approov.class)) {
            ApproovTestSupport.initializeApproovService(approov);
            listApiHost(approov);
            ApproovService.setServiceMutator(new RecordingMutator(false, null));
            RecordingHurlStack stack = new RecordingHurlStack();

            Approov.TokenFetchResult noServiceResult =
                    ApproovTestSupport.tokenResult(Approov.TokenFetchStatus.NO_APPROOV_SERVICE);
            approov.when(() -> Approov.fetchApproovTokenAndWait("https://api.example.com/reply"))
                    .thenReturn(noServiceResult);

            // the app's own exception is reported as a failure of the hook, with the original as its cause
            ApproovException error = assertThrows(
                    ApproovException.class,
                    () -> stack.executeRequest(
                            ApproovTestSupport.request("https://api.example.com/reply"),
                            new LinkedHashMap<>()));

            assertEquals(ApproovException.class, error.getClass());
            assertTrue(error.getMessage().startsWith("ApproovServiceMutator.handleRequestFetchTokenResult failed: "));
            assertTrue(error.getCause() instanceof ApproovNetworkException);
            assertEquals("custom block", error.getCause().getMessage());
            assertNull(stack.capturedRequest);
        }
    }
}
