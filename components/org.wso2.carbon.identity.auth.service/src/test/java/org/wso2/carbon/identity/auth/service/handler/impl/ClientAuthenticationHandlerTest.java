/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.auth.service.handler.impl;

import org.apache.commons.codec.binary.Base64;
import org.apache.commons.logging.Log;
import org.apache.http.HttpHeaders;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.auth.service.AuthenticationContext;
import org.wso2.carbon.identity.auth.service.AuthenticationRequest;
import org.wso2.carbon.identity.auth.service.exception.AuthenticationFailException;
import org.wso2.carbon.identity.auth.service.util.StaticLogSwap;

import java.nio.charset.StandardCharsets;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.fail;

public class ClientAuthenticationHandlerTest {

    private AuthenticationContext mockAuthenticationContext;
    private AuthenticationRequest mockAuthenticationRequest;
    private ClientAuthenticationHandler handler;

    @BeforeMethod
    public void setUp() {

        mockAuthenticationContext = mock(AuthenticationContext.class);
        mockAuthenticationRequest = mock(AuthenticationRequest.class);
        handler = new ClientAuthenticationHandler();
        when(mockAuthenticationContext.getAuthenticationRequest()).thenReturn(mockAuthenticationRequest);
    }

    @DataProvider(name = "malformedClientCredentials")
    public Object[][] malformedClientCredentials() {

        String credentialsError = "Error occurred while trying to authenticate. The auth application credentials "
                + "are not defined correctly.";
        String headerError = "Error occurred while trying to authenticate. The " + HttpHeaders.AUTHORIZATION +
                " header values are not defined correctly.";
        return new Object[][]{
                {"Client " + encode("dashboard:"), credentialsError},
                {"Client " + encode("dashboard"), credentialsError},
                {"Client a b", headerError}
        };
    }

    @Test(dataProvider = "malformedClientCredentials")
    public void testDoAuthenticate_MalformedCredentials_ShouldFailWithoutErrorLog(String header,
                                                                                  String expectedMessage)
            throws Exception {

        when(mockAuthenticationRequest.getHeader(HttpHeaders.AUTHORIZATION)).thenReturn(header);
        Log mockLog = mock(Log.class);
        try (StaticLogSwap ignored = StaticLogSwap.swap(ClientAuthenticationHandler.class, mockLog)) {
            try {
                handler.doAuthenticate(mockAuthenticationContext);
                fail("Malformed client credentials must not authenticate.");
            } catch (AuthenticationFailException e) {
                assertEquals(e.getMessage(), expectedMessage);
            }
        }
        // A client sending malformed credentials is a client error, not a server error.
        verify(mockLog, never()).error(any());
        verify(mockLog, never()).error(any(), any(Throwable.class));
        verify(mockLog).debug(expectedMessage);
    }

    private static String encode(String value) {

        return Base64.encodeBase64String(value.getBytes(StandardCharsets.UTF_8));
    }
}
