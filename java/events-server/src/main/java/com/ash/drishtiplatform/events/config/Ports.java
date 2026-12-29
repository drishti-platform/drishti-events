/*
 * Drishti Events · signals between the applications of one person or one group.
 *
 * Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>.
 * All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 *
 * This file is the confidential and proprietary property of Ashutosh Sinha.
 * Unauthorised copying, use, modification, distribution or disclosure of this
 * file, via any medium, is strictly prohibited except with the express prior
 * written permission of the copyright holder.
 *
 * See the LICENSE file in the root of this repository for the full terms.
 */
package com.ash.drishtiplatform.events.config;

import org.apache.catalina.connector.Connector;
import org.springframework.boot.web.embedded.tomcat.TomcatWebServer;
import org.springframework.boot.web.servlet.context.ServletWebServerInitializedEvent;
import org.springframework.context.ApplicationListener;

/** The ports actually listening (a setting of 0 takes any free port, as tests do). */
public final class Ports implements ApplicationListener<ServletWebServerInitializedEvent> {

    private volatile Connector adminConnector;
    private volatile int publicPort = -1;
    private volatile int adminPort = -1;

    @Override
    public void onApplicationEvent(ServletWebServerInitializedEvent event) {
        if (event.getWebServer() instanceof TomcatWebServer t) {
            for (Connector c : t.getTomcat().getService().findConnectors()) {
                if (c == adminConnector) {
                    adminPort = c.getLocalPort();
                } else {
                    publicPort = c.getLocalPort();
                }
            }
        }
    }

    /** @param c the admin connector, as added to the server */
    void adminConnector(Connector c) {
        this.adminConnector = c;
    }

    /**
     * @param c a connector
     * @return whether it is the admin connector
     */
    public boolean isAdmin(Connector c) {
        return c != null && c == adminConnector;
    }

    /** @return the public port */
    public int publicPort() {
        return publicPort;
    }

    /** @return the admin port */
    public int adminPort() {
        return adminPort;
    }
}
