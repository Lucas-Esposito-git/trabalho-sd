package br.senai.fatesg.sa3.common.db;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

/** Pool de conexoes JDBC (HikariCP) para o PostgreSQL de cada servico. */
public final class Database {

    private Database() {
    }

    public static HikariDataSource create(String poolName, String jdbcUrl, String user, String password, int poolSize) {
        HikariConfig cfg = new HikariConfig();
        cfg.setPoolName(poolName);
        cfg.setJdbcUrl(jdbcUrl);
        cfg.setUsername(user);
        cfg.setPassword(password);
        cfg.setMaximumPoolSize(poolSize);
        cfg.setAutoCommit(true);
        // tenta conectar por ate 60s na partida (o PostgreSQL pode ainda estar inicializando)
        cfg.setInitializationFailTimeout(60_000);
        cfg.setConnectionTimeout(5_000);
        return new HikariDataSource(cfg);
    }
}
