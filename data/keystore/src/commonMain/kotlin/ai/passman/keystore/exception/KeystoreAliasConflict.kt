package ai.passman.keystore.exception

class KeystoreAliasConflict(val alias: String) : IllegalStateException("Keystore alias already exists: $alias")
