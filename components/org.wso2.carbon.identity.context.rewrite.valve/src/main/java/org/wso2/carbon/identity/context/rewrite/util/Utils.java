/*
 * Copyright (c) 2016-2026, WSO2 LLC. (https://www.wso2.com).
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

package org.wso2.carbon.identity.context.rewrite.util;

import com.google.gson.JsonObject;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.organization.management.service.constant.OrganizationManagementConstants;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;
import org.apache.commons.lang.StringUtils;
import org.wso2.carbon.identity.auth.service.AuthenticationManager;
import org.wso2.carbon.identity.auth.service.module.ResourceConfig;
import org.wso2.carbon.identity.auth.service.module.ResourceConfigKey;
import org.wso2.carbon.identity.auth.service.util.AuthConfigurationUtil;
import org.wso2.carbon.identity.auth.service.util.Constants;

import javax.servlet.ServletContext;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;

import static org.wso2.carbon.identity.context.rewrite.constant.RewriteConstants.CONTENT_TYPE_APPLICATION_JSON;
import static org.wso2.carbon.identity.context.rewrite.constant.RewriteConstants.ERROR_CODE;
import static org.wso2.carbon.identity.context.rewrite.constant.RewriteConstants.ERROR_DESCRIPTION;
import static org.wso2.carbon.identity.context.rewrite.constant.RewriteConstants.ERROR_MESSAGE;
import static org.wso2.carbon.identity.context.rewrite.constant.RewriteConstants.ORGANIZATION_PATH_PARAM;
import static org.wso2.carbon.identity.context.rewrite.constant.RewriteConstants.VALIDATE_DISPATCH_AUTHORIZATION_CONFIG;

public class Utils {

    public static String getTenantDomainFromURLMapping(Request request) {
        String requestURI = request.getRequestURI();
        String domain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;

        if (requestURI.contains("/t/")) {
            String temp = requestURI.substring(requestURI.indexOf("/t/") + 3);
            int index = temp.indexOf('/');
            if (index != -1) {
                temp = temp.substring(0, index);
                domain = temp;
            }
        }
        return domain;
    }

    public static String getOrganizationDomainFromURL(String requestURI) {

        String domain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
        String domainInRequestPath = requestURI.substring(requestURI.indexOf(ORGANIZATION_PATH_PARAM) + 3);
        int index = domainInRequestPath.indexOf('/');
        if (index != -1) {
            domainInRequestPath = domainInRequestPath.substring(0, index);
            domain = domainInRequestPath;
        }
        return domain;
    }

    public static void handleErrorResponse(int errorCode, String errorMessage, String errorDescription,
                                           Response response) throws IOException {

        response.setContentType(CONTENT_TYPE_APPLICATION_JSON);
        response.setStatus(errorCode);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        JsonObject errorResponse = new JsonObject();
        errorResponse.addProperty(ERROR_CODE, errorCode);
        errorResponse.addProperty(ERROR_MESSAGE, errorMessage);
        errorResponse.addProperty(ERROR_DESCRIPTION, errorDescription);
        response.getWriter().print(errorResponse);
    }

    /**
     * Check whether the request is for organization resources under super tenant.
     *
     * @return True if the request send for accessing an organization of the super tenant.
     */
    public static boolean isAccessingOrganizationUnderSuperTenant() {

        // The root tenant domain is set when accessing organization resources.
        String rootTenantDomain = (String) IdentityUtil.threadLocalProperties.get()
                .get(OrganizationManagementConstants.ROOT_TENANT_DOMAIN);
        return MultitenantConstants.SUPER_TENANT_DOMAIN_NAME.equals(rootTenantDomain);
    }

    /**
     * Whether the dispatch-authorization guard is enabled.
     *
     * @return True if the guard should run.
     */
    public static boolean isDispatchAuthorizationValidationEnabled() {

        String config = IdentityUtil.getProperty(VALIDATE_DISPATCH_AUTHORIZATION_CONFIG);
        return StringUtils.isBlank(config) || Boolean.parseBoolean(config);
    }

    /**
     * Checks the request resolved to exactly the selected context, not a wider one. getContext() falls
     * back to the nearest deployed ancestor (e.g. "/api/identity/typingdna/v1.0/" -> "/api"); that
     * widening must not be dispatched across.
     *
     * @param targetContext    The resolved target context.
     * @param contextToForward The context the valve intended to dispatch to.
     * @return True if the resolved context path equals the intended context.
     */
    public static boolean resolvesToExactContext(ServletContext targetContext, String contextToForward) {

        if (targetContext == null) {
            return false;
        }
        return contextToForward.replaceAll("/+$", "").equals(targetContext.getContextPath());
    }

    /**
     * Checks a webapp forward stays within the inbound authorization. Rebuilds the dispatch path from
     * the resolved context and dispatch location, lifting any "/o" organization marker to the front.
     *
     * @param request          The current request.
     * @param targetContext    The resolved target context.
     * @param dispatchLocation The path within the target context to be dispatched.
     * @return True if the dispatch path is authorized for the same resource as the inbound URI.
     */
    public static boolean isWebAppDispatchAuthorized(Request request, ServletContext targetContext,
                                                     String dispatchLocation) {

        if (dispatchLocation.startsWith(ORGANIZATION_PATH_PARAM)) {
            return isDispatchedPathAuthorized(request,
                    targetContext.getContextPath() + dispatchLocation.substring(2));
        }
        return isDispatchedPathAuthorized(request, targetContext.getContextPath() + dispatchLocation);
    }

    /**
     * The resource authorization matched on the inbound URI must equal the resource the
     * dispatch path matches. Ensures the "/o" marker up front when the inbound resource was org-scoped.
     *
     * @param request      The current request, carrying the resource matched on the inbound URI.
     * @param dispatchPath The path that will actually be dispatched.
     * @return True if both paths match the same authorization rule.
     */
    public static boolean isDispatchedPathAuthorized(Request request, String dispatchPath) {

        Object matchedAttribute = request.getAttribute(Constants.AUTHORIZED_RESOURCE_CONFIG);
        ResourceConfig authorizedResource = (matchedAttribute instanceof ResourceConfig)
                ? (ResourceConfig) matchedAttribute : null;
        String effectivePath = buildEffectiveDispatchPath(dispatchPath, authorizedResource);
        try {
            effectivePath = AuthConfigurationUtil.getInstance().getNormalizedRequestURI(effectivePath);
        } catch (URISyntaxException | IOException e) {
            return false;
        }
        ResourceConfig dispatchedResource = AuthenticationManager.getInstance().getSecuredResource(
                new ResourceConfigKey(effectivePath, request.getMethod()));
        return buildRuleSignature(authorizedResource).equals(buildRuleSignature(dispatchedResource));
    }

    /**
     * Rebuilds the dispatch path into the qualified form authorization matched on the inbound URI, so
     * the re-match hits the same rule.
     *
     * @param dispatchPath       The path that will actually be dispatched.
     * @param authorizedResource The resource authorization matched on the inbound URI.
     * @return The path to re-match against the authorization rules.
     */
    private static String buildEffectiveDispatchPath(String dispatchPath, ResourceConfig authorizedResource) {

        String appResidentOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .getApplicationResidentOrganizationId();
        if (StringUtils.isNotBlank(appResidentOrgId)) {
            String tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
            return "/t/" + tenantDomain + ORGANIZATION_PATH_PARAM + appResidentOrgId + dispatchPath;
        }
        boolean isOrganizationResource = authorizedResource != null && authorizedResource.getContext() != null
                && authorizedResource.getContext().contains(ORGANIZATION_PATH_PARAM);
        if (isOrganizationResource && !dispatchPath.startsWith(ORGANIZATION_PATH_PARAM)) {
            return "/o" + dispatchPath;
        }
        return dispatchPath;
    }

    private static String buildRuleSignature(ResourceConfig resource) {

        if (resource == null) {
            return StringUtils.EMPTY;
        }
        return resource.isSecured() + "|" + resource.getHttpMethod() + "|" + resource.getContext()
                + "|" + resource.getPermissions() + "|" + resource.getScopes();
    }
}
