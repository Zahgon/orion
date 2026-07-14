
use crate::errors::UnknownCryptoError;

construct_secret_key_variable_size! {
    
    (SecretKey, test_secret_key, 32)
}

construct_salt_variable_size! {
    
    (Salt, test_salt, 16)
}

construct_secret_key_variable_size! {
    
    (Password, test_password, 32)
}
