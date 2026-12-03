/*
 * Copyright (c) 2023, WSO2 LLC. (https://www.wso2.com).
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

package org.wso2.carbon.identity.auth.valve;

import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.common.exception.InvalidOAuthClientException;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2TokenValidationService;
import org.wso2.carbon.identity.oauth2.client.authentication.OAuthClientAuthnException;
import org.wso2.carbon.identity.oauth2.dto.OAuth2ClientApplicationDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationRequestDTO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.utils.multitenancy.MultitenantUtils;

import java.io.IOException;
import java.net.URI;
import java.text.ParseException;
import java.util.Optional;

import javax.servlet.ServletException;

import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth10AParams.OAUTH_CONSUMER_KEY;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Params.CLIENT_ID;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.TENANT_NAME_FROM_CONTEXT;

/**
 * This valve is used to resolve the tenant domain of the OAuth application.
 *
 * When tenant qualified urls are not enabled, we need to set the tenant domain of the oauth app to the thread
 * local. This is because with the client id tenant uniqueness improvement, DAO layer requires the tenant domain
 * and client id to retrieve an app when the tenant is not available in the request path. Note that when tenant
 * qualified urls are disabled, client id is unique across the server.
 */
public class OAuthAppTenantResolverValve extends ValveBase {

    private static final Log LOG = LogFactory.getLog(OAuthAppTenantResolverValve.class);
    private static final int INVALID_TENANT_ID = -1;
    private static final String USERINFO_PATH = "/userinfo";
    private static String oAuthContextPath = null;
    private static String oAuth2ContextPath = null;

    @Override
    public void invoke(Request request, Response response) throws IOException, ServletException {

        boolean newTenantFlowStarted = false;
        try {
            String clientId;
            if (!isOAuthRequest(request)) {
                clientId = extractClientIDFromAuthzHeader(request);
            } else if (isUserInfoRequest(request)) {
                // The userinfo endpoint reads the request body itself, so request parameters are not read here.
                clientId = extractClientIDFromBearerJWT(request);
            } else {
                clientId = extractClientIDFromOauthRequest(request);
            }

            String appTenant = "";
            OAuthAppDO oAuthAppDO = null;
            if (StringUtils.isNotEmpty(clientId)) {
                try {
                    oAuthAppDO = OAuth2Util.getAppInformationByClientIdOnly(clientId);
                } catch (IdentityOAuth2Exception e) {
                    if (LOG.isDebugEnabled()) {
                        LOG.debug("Error while getting oauth app for client Id: " + clientId, e);
                    }
                } catch (InvalidOAuthClientException e) {
                    if (LOG.isDebugEnabled()) {
                        LOG.debug("Could not find an application with given client Id: " + clientId, e);
                    }
                }
                appTenant = OAuth2Util.getTenantDomainOfOauthApp(oAuthAppDO);
            }

            // If no client application is found for the given client ID and a basic auth header with
            // resource-owner credentials exists, extract the tenant domain from the username.
            if (oAuthAppDO == null && OAuth2Util.isBasicAuthorizationHeaderExists(request)) {
                appTenant = extractTenantDomainFromUserName(request);
            }

            int appTenantId = getTenantId(appTenant);
            if (appTenantId != INVALID_TENANT_ID) {
                if (LOG.isDebugEnabled()) {
                    LOG.debug("Starting tenant flow for tenant: " + appTenant);
                }
                IdentityUtil.threadLocalProperties.get().put(TENANT_NAME_FROM_CONTEXT, appTenant);
                PrivilegedCarbonContext.startTenantFlow();
                PrivilegedCarbonContext carbonContext = PrivilegedCarbonContext.getThreadLocalCarbonContext();
                carbonContext.setTenantId(appTenantId);
                carbonContext.setTenantDomain(appTenant);
                newTenantFlowStarted = true;
            }

            getNext().invoke(request, response);
        } finally {
            // Clear thread local tenant name.
            unsetThreadLocalContextTenantName();
            // End tenant flow if started in this valve.
            if (newTenantFlowStarted) {
                if (LOG.isDebugEnabled()) {
                    LOG.debug("Ending tenant flow for tenant: " +
                            PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain());
                }
                PrivilegedCarbonContext.endTenantFlow();
            }
        }
    }

    private int getTenantId(String tenantDomain) {

        if (StringUtils.isEmpty(tenantDomain)) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Tenant domain is empty.");
            }
            return INVALID_TENANT_ID;
        }

        try {
            return IdentityTenantUtil.getTenantId(tenantDomain);
        } catch (Exception e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Could not resolve tenant Id for tenant domain: " + tenantDomain, e);
            }
            return INVALID_TENANT_ID;
        }
    }

    /**
     * Extracts the client ID from oauth request.
     *
     * @param request Request.
     * @return client ID.
     */
    private String extractClientIDFromOauthRequest(Request request) {

        String clientId = request.getParameter(CLIENT_ID);

        if (StringUtils.isEmpty(clientId) && isOAuth10ARequest(request)) {
            clientId = request.getParameter(OAUTH_CONSUMER_KEY);
        }

        // If empty, try to get the client id from the authorization header.
        if (StringUtils.isEmpty(clientId)) {
            if (OAuth2Util.isBasicAuthorizationHeaderExists(request)) {
                try {
                    String[] credentials = OAuth2Util.extractCredentialsFromAuthzHeader(request);
                    if (credentials != null) {
                        clientId = credentials[0];
                    }
                } catch (OAuthClientAuthnException e) {
                    if (LOG.isDebugEnabled()) {
                        LOG.debug("Error while extracting credentials from authorization header.", e);
                    }
                }
            }
        }

        return clientId;
    }

    /**
     * Extracts the client ID from non oauth request.
     * This method validates the opaque token or the JWT in the authorization header and extracts the client ID
     * of the application owning the token.
     *
     * @param request Request.
     * @return Client ID.
     */
    private String extractClientIDFromAuthzHeader(Request request) {

        String bearerToken = getBearerToken(request);
        String clientId = "";
        if (StringUtils.isNotBlank(bearerToken)) {
            if (OAuth2Util.isJWT(bearerToken)) {
                clientId =  resolveClientIdFromJWT(bearerToken);
            } else {
                clientId = resolveClientIdFromOpaqueToken(bearerToken);
            }
        }

        return clientId;
    }

    /**
     * Client ID of a JWT Bearer token. Opaque tokens are left to the endpoint, which resolves them without a tenant.
     */
    private String extractClientIDFromBearerJWT(Request request) {

        String bearerToken = getBearerToken(request);
        return StringUtils.isNotBlank(bearerToken) && OAuth2Util.isJWT(bearerToken) ?
                resolveClientIdFromJWT(bearerToken) : "";
    }

    private String getBearerToken(Request request) {

        try {
            return OAuth2Util.extractBearerTokenFromAuthzHeader(request);
        } catch (OAuthClientAuthnException e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Error while extracting token from authorization header.", e);
            }
            return null;
        }
    }

    /**
     * Resolves client ID from the JWT in authorization header.
     *
     * @param bearerToken Bearer token.
     * @return Client ID.
     */
    private String resolveClientIdFromJWT(String bearerToken) {

        String clientId = "";
        try {
            JWT decodedToken = JWTParser.parse(bearerToken);
            IdentityUtil.validateJWTDepth(bearerToken);
            clientId = decodedToken.getJWTClaimsSet().getStringClaim("client_id");
        } catch (ParseException e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Error while extracting client id from JWT.", e);
            }
        }

        return clientId;
    }

    /**
     * Resolves client ID from the opaque token in authorization header.
     *
     * @param bearerToken Bearer token.
     * @return Client ID.
     */
    private String resolveClientIdFromOpaqueToken(String bearerToken) {

        OAuth2TokenValidationRequestDTO validationRequest = new OAuth2TokenValidationRequestDTO();

        OAuth2TokenValidationRequestDTO.OAuth2AccessToken accessToken = validationRequest.new OAuth2AccessToken();
        accessToken.setIdentifier(bearerToken);
        accessToken.setTokenType("Bearer");
        validationRequest.setAccessToken(accessToken);

        // If opaque token is valid, retrieve the client application.
        OAuth2ClientApplicationDTO clientApplication = new OAuth2TokenValidationService().
                findOAuthConsumerIfTokenIsValid(validationRequest);

        return Optional.ofNullable(clientApplication)
                .map(OAuth2ClientApplicationDTO::getConsumerKey)
                .orElse(null);
    }

    /**
     * Extract tenant domain from username of basic authz header.
     *
     * @param request Request.
     * @return Tenant domain.
     */
    private String extractTenantDomainFromUserName(Request request) {

        String tenantQualifiedUsername = "";
        try {
            String[] credentials = OAuth2Util.extractCredentialsFromAuthzHeader(request);
            if (credentials != null) {
                tenantQualifiedUsername = credentials[0];
            }
        } catch (OAuthClientAuthnException e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Error while extracting credentials from authorization header.", e);
            }
        }

        return MultitenantUtils.getTenantDomain(tenantQualifiedUsername);
    }

    /**
     * Check whether the request is an OAuth request.
     *
     * @param request Http servlet request.
     * @return True if the request is an OAuth request.
     */
    private boolean isOAuthRequest(Request request) {

        initContextPaths();
        String contextPath = getMappedContextPath(request);
        return contextPath != null && (contextPath.equals(oAuth2ContextPath) || contextPath.equals(oAuthContextPath));
    }

    /**
     * Check whether the request is for the OAuth 2.0 userinfo endpoint.
     */
    private boolean isUserInfoRequest(Request request) {

        initContextPaths();
        String pathInfo = request.getPathInfo();
        return pathInfo != null && (pathInfo.equals(USERINFO_PATH) || pathInfo.startsWith(USERINFO_PATH + "/"))
                && oAuth2ContextPath.equals(getMappedContextPath(request));
    }

    /**
     * Context path Tomcat mapped the request to. It does not depend on the request host, port or proxy context path.
     */
    private String getMappedContextPath(Request request) {

        return request.getContext() == null ? null : request.getContext().getPath();
    }

    /**
     * Check whether the request is an OAuth 1.0 request.
     *
     * @param request Http servlet request.
     * @return True if the request is an OAuth 1.0 request.
     */
    private boolean isOAuth10ARequest(Request request) {

        initContextPaths();
        return oAuthContextPath.equals(getMappedContextPath(request));
    }

    /**
     * Unset the context tenant name from thread local properties.
     */
    private void unsetThreadLocalContextTenantName() {

        if (IdentityUtil.threadLocalProperties.get().get(TENANT_NAME_FROM_CONTEXT) != null) {
            IdentityUtil.threadLocalProperties.get().remove(TENANT_NAME_FROM_CONTEXT);
        }
    }

    /**
     * Initialize the context paths of the OAuth endpoints.
     */
    private void initContextPaths() {

        if (oAuthContextPath == null) {
            oAuthContextPath = getContextPath("/oauth");
        }
        if (oAuth2ContextPath == null) {
            oAuth2ContextPath = getContextPath("/oauth2");
        }
    }

    /**
     * Context path of an OAuth endpoint, taken from the server URL so that a web context root is kept.
     */
    private static String getContextPath(String endpoint) {

        String serverUrl = IdentityUtil.getServerURL(endpoint, false, true);
        try {
            return URI.create(serverUrl).getPath();
        } catch (IllegalArgumentException e) {
            LOG.warn("Could not read the path of the server URL: " + serverUrl + ". Using " + endpoint + ".", e);
            return endpoint;
        }
    }
}
