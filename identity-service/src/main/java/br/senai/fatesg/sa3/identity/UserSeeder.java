package br.senai.fatesg.sa3.identity;

import br.senai.fatesg.sa3.common.config.Env;
import br.senai.fatesg.sa3.proto.common.Role;
import org.mindrot.jbcrypt.BCrypt;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.SQLException;

/**
 * Cria os usuarios de demonstracao na primeira execucao. As senhas sao lidas de variaveis de ambiente
 * (com valores padrao apenas para o ambiente academico) e gravadas somente como hash BCrypt.
 */
public final class UserSeeder {

    private static final Logger log = LoggerFactory.getLogger(UserSeeder.class);

    private final UserRepository repository;

    public UserSeeder(UserRepository repository) {
        this.repository = repository;
    }

    public void seedIfEmpty() throws SQLException {
        if (repository.count() > 0) {
            return;
        }
        add("u-admin", "admin", "SEED_PASSWORD_ADMIN", "Admin@123", Role.ADMIN, null);
        add("u-alfa", "lojista.alfa", "SEED_PASSWORD_ALFA", "Alfa@123", Role.MERCHANT, "loja-alfa");
        add("u-beta", "lojista.beta", "SEED_PASSWORD_BETA", "Beta@123", Role.MERCHANT, "loja-beta");
        add("u-joao", "entregador.joao", "SEED_PASSWORD_JOAO", "Joao@123", Role.COURIER, null);
        add("u-maria", "entregador.maria", "SEED_PASSWORD_MARIA", "Maria@123", Role.COURIER, null);
        log.info("Usuarios de demonstracao criados (senhas com hash BCrypt)");
    }

    private void add(String id, String username, String passwordEnv, String defaultPassword, Role role, String tenant)
            throws SQLException {
        String hash = BCrypt.hashpw(Env.get(passwordEnv, defaultPassword), BCrypt.gensalt(IdentityServiceImpl.BCRYPT_COST));
        repository.insert(new UserRepository.User(id, username, hash, role, tenant, true));
    }
}
