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

package org.wso2.carbon.identity.auth.service.util;

import org.apache.commons.logging.Log;

import java.lang.reflect.Field;

/**
 * Replaces a class's {@code private static final Log log} with the given logger and puts the original back on
 * close. Uses Unsafe because static final fields cannot be set through reflection on Java 12+.
 */
public class StaticLogSwap implements AutoCloseable {

    private final sun.misc.Unsafe unsafe;
    private final Object fieldBase;
    private final long fieldOffset;
    private final Object original;

    private StaticLogSwap(Class<?> owner, Log replacement) throws ReflectiveOperationException {

        Field logField = owner.getDeclaredField("log");
        logField.setAccessible(true);
        Field unsafeField = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        unsafe = (sun.misc.Unsafe) unsafeField.get(null);
        fieldBase = unsafe.staticFieldBase(logField);
        fieldOffset = unsafe.staticFieldOffset(logField);
        original = unsafe.getObject(fieldBase, fieldOffset);
        unsafe.putObject(fieldBase, fieldOffset, replacement);
    }

    public static StaticLogSwap swap(Class<?> owner, Log replacement) throws ReflectiveOperationException {

        return new StaticLogSwap(owner, replacement);
    }

    @Override
    public void close() {

        unsafe.putObject(fieldBase, fieldOffset, original);
    }
}
