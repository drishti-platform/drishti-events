package com.ash.drishtiplatform.events.config;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Parameter;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.boot.context.properties.bind.Name;

/**
 * Generates docs/CONFIGURATION.md from {@link EventsProperties}: one row per setting (name, type, default, meaning, environment variable).
 * Run {@code java -cp <jar> ... ConfigDoc <absolute output path>} or the operator command {@code config-doc}; a test compares.
 */
public final class ConfigDoc {

    private static final String PREFIX = "drishti.events";

    private ConfigDoc() {
    }

    /**
     * @return the whole document
     */
    public static String render() {
        StringBuilder sb = new StringBuilder();
        sb.append("<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->\n");
        sb.append("# Configuration\n\n");
        sb.append("Every setting of Drishti Events. This document is generated from the server's settings classes "
                + "(`python tools/drishti_events.py config-doc`); a test fails when it is stale, so it is always complete.\n\n");
        sb.append("Settings come from `config/application.yaml` (the file named by `--spring.config.additional-location`), Java system properties "
                + "(`-Ddrishti.events.public.port=18500`) or environment variables (the last column). Secrets are never settings: a setting names the "
                + "environment variable that holds the secret (`...key-env`, `...secret-env`).\n\n");
        sb.append("| Setting | Type | Default | Meaning | Environment variable |\n|---|---|---|---|---|\n");
        walk(EventsProperties.class, PREFIX, sb);
        sb.append("\nLists (`apps`, `services`, `switches.locks`, `admin.tail-show-data-topics`) are written in YAML as lists; "
                + "an environment variable addresses one item by its index, for example `DRISHTI_EVENTS_APPS_0_ID`.\n");
        return sb.toString();
    }

    private static void walk(Class<?> type, String prefix, StringBuilder sb) {
        Constructor<?> ctor = canonical(type);
        RecordComponent[] comps = type.getRecordComponents();
        Parameter[] params = ctor.getParameters();
        for (int i = 0; i < comps.length; i++) {
            RecordComponent rc = comps[i];
            Parameter p = params[i];
            Name n = p.getAnnotation(Name.class);
            String key = prefix + "." + (n != null ? n.value() : kebab(rc.getName()));
            Doc doc = rc.getAnnotation(Doc.class);
            Class<?> t = rc.getType();
            if (t.isRecord()) {
                walk(t, key, sb);
                continue;
            }
            Class<?> item = listItem(rc.getGenericType());
            if (item != null && item.isRecord()) {
                walk(item, key + "[]", sb);
                continue;
            }
            DefaultValue dv = p.getAnnotation(DefaultValue.class);
            String def = dv == null || dv.value().length == 0 ? "" : String.join(",", dv.value());
            String typeName = item != null ? "list of " + item.getSimpleName().toLowerCase(Locale.ROOT) : t.getSimpleName().toLowerCase(Locale.ROOT);
            sb.append("| `").append(key).append("` | ").append(typeName).append(" | ")
                    .append(def.isEmpty() ? "(empty)" : "`" + def + "`").append(" | ")
                    .append(doc == null ? "" : doc.value().replace("|", "\\|")).append(" | `")
                    .append(env(key)).append("` |\n");
        }
    }

    private static Class<?> listItem(Type g) {
        if (g instanceof ParameterizedType pt && pt.getRawType() == List.class && pt.getActualTypeArguments()[0] instanceof Class<?> c) {
            return c;
        }
        return null;
    }

    private static Constructor<?> canonical(Class<?> type) {
        Class<?>[] types = java.util.Arrays.stream(type.getRecordComponents()).map(RecordComponent::getType).toArray(Class<?>[]::new);
        try {
            return type.getDeclaredConstructor(types);
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(type + " has no canonical constructor", e);
        }
    }

    static String kebab(String camel) {
        return camel.replaceAll("([a-z0-9])([A-Z])", "$1-$2").toLowerCase(Locale.ROOT);
    }

    static String env(String key) {
        return key.replace("[]", "_0").replace('.', '_').replace("-", "").toUpperCase(Locale.ROOT);
    }

    /**
     * Writes the document.
     * @param args the absolute output path
     * @throws IOException when it cannot be written
     */
    public static void main(String[] args) throws IOException {
        if (args.length != 1 || !Path.of(args[0]).isAbsolute()) {
            System.err.println("usage: ConfigDoc <absolute path of docs/CONFIGURATION.md>");
            System.exit(2);
        }
        Files.writeString(Path.of(args[0]), render(), StandardCharsets.UTF_8);
    }
}
