package com.common.auth.repository;

import com.common.auth.domain.UserAccount;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserAccountRepository extends JpaRepository<UserAccount, String> {
    Optional<UserAccount> findByUsernameNormalized(String usernameNormalized);
    Optional<UserAccount> findByEmailNormalized(String emailNormalized);
    boolean existsByUsernameNormalized(String usernameNormalized);
    boolean existsByEmailNormalized(String emailNormalized);
}
