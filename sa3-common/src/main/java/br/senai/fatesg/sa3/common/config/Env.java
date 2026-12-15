package br.senai.fatesg.sa3.common.config;

import java.nio.file.Path;

/** Leitura de configuracao por variaveis de ambiente (12-factor), usada em todos os servicos. */
public final class Env {

    private Env() {
    }

    public static String get(String name, String defaultValue) {
        String value = System.getenv(name);
        return (value == null || value.isBlank()) ? defaultValue : value.trim();
    }

    public static String require(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Variavel de ambiente obrigatoria ausente: " + name);
        }
        return value.trim();
    }

    public static int getInt(String name, int defaultValue) {
        return Integer.parseInt(get(name, Integer.toString(defaultValue)));
    }

    public static long getLong(String name, long defaultValue) {
        return Long.parseLong(get(name, Long.toString(defaultValue)));
    }

    public static Path path(String name, String defaultValue) {
        return Path.of(get(name, defaultValue));
    }
}
