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
package com.ash.drishtiplatform.events;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.ApplicationPidFileWriter;

/**
 * Drishti Events: a standalone server through which applications open in one person's browser (or one group's) tell each other what the
 * person is doing. Signals, never bulk data. {@code java -jar drishti-events-<version>.jar --spring.config.additional-location=<abs>/application.yaml}
 */
@SpringBootApplication
public class EventsApplication {

    /** @param args Spring Boot arguments */
    public static void main(String[] args) {
        SpringApplication app = new SpringApplication(EventsApplication.class);
        app.addListeners(new ApplicationPidFileWriter());
        app.run(args);
    }
}
