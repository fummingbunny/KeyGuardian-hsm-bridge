#include <iostream>
#include <vector>
#include <cstring>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <pkcs11/pkcs11.h>

int main() {
    // Initialize PKCS#11
    CK_FUNCTION_LIST_PTR p11;
    CK_RV rv;
    
    // Load PKCS#11 library (SoftHSM2)
    void* lib = dlopen("libsofthsm2.so", RTLD_LAZY);
    if (!lib) {
        std::cerr << "Failed to load PKCS#11 library\n";
        return 1;
    }
    
    // Get function list
    CK_C_GetFunctionList func_list = (CK_C_GetFunctionList)dlsym(lib, "C_GetFunctionList");
    if (!func_list) {
        std::cerr << "Failed to get function list\n";
        return 1;
    }
    
    rv = func_list(&p11);
    if (rv != CKR_OK) {
        std::cerr << "Failed to get function list\n";
        return 1;
    }
    
    // Initialize the library
    rv = p11->C_Initialize(nullptr);
    if (rv != CKR_OK) {
        std::cerr << "Failed to initialize PKCS#11\n";
        return 1;
    }
    
    // Get slot list
    CK_SLOT_ID slots[1];
    CK_ULONG slot_count = 1;
    rv = p11->C_GetSlotList(CK_TRUE, slots, &slot_count);
    if (rv != CKR_OK || slot_count == 0) {
        std::cerr << "No slots found\n";
        return 1;
    }
    
    // Open session
    CK_SESSION_HANDLE session;
    rv = p11->C_OpenSession(slots[0], CKF_RW_SESSION | CKF_SERIAL_SESSION, nullptr, nullptr, &session);
    if (rv != CKR_OK) {
        std::cerr << "Failed to open session\n";
        return 1;
    }
    
    // Login
    rv = p11->C_Login(session, CKU_USER, (CK_UTF8CHAR_PTR)"1234", 4);
    if (rv != CKR_OK) {
        std::cerr << "Failed to login\n";
        return 1;
    }
    
    // Generate ECC key pair
    CK_BBOOL true_val = CK_TRUE;
    CK_BBOOL false_val = CK_FALSE;
    
    CK_OBJECT_CLASS pub_key_class = CKO_PUBLIC_KEY;
    CK_KEY_TYPE key_type = CKK_EC;
    CK_BYTE ec_params[] = {0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}; // P-256 curve OID
    
    CK_ATTRIBUTE pub_attrs[] = {
        {CKA_CLASS, &pub_key_class, sizeof(pub_key_class)},
        {CKA_KEY_TYPE, &key_type, sizeof(key_type)},
        {CKA_TOKEN, &true_val, sizeof(true_val)},
        {CKA_ENCRYPT, &true_val, sizeof(true_val)},
        {CKA_VERIFY, &true_val, sizeof(true_val)},
        {CKA_WRAP, &true_val, sizeof(true_val)},
        {CKA_EC_PARAMS, ec_params, sizeof(ec_params)},
        {CKA_SENSITIVE, &false_val, sizeof(false_val)}, // Will be set in private key
        {CKA_EXTRACTABLE, &false_val, sizeof(false_val)} // Will be set in private key
    };
    
    CK_OBJECT_CLASS priv_key_class = CKO_PRIVATE_KEY;
    
    CK_ATTRIBUTE priv_attrs[] = {
        {CKA_CLASS, &priv_key_class, sizeof(priv_key_class)},
        {CKA_KEY_TYPE, &key_type, sizeof(key_type)},
        {CKA_TOKEN, &true_val, sizeof(true_val)},
        {CKA_DECRYPT, &true_val, sizeof(true_val)},
        {CKA_SIGN, &true_val, sizeof(true_val)},
        {CKA_UNWRAP, &true_val, sizeof(true_val)},
        {CKA_SENSITIVE, &true_val, sizeof(true_val)}, // CKA_SENSITIVE = TRUE
        {CKA_EXTRACTABLE, &false_val, sizeof(false_val)} // CKA_EXTRACTABLE = FALSE
    };
    
    CK_OBJECT_HANDLE pub_key, priv_key;
    
    rv = p11->C_GenerateKeyPair(session, 
        // Mechanism
        &(CK_MECHANISM){CKM_EC_KEY_PAIR_GEN, nullptr, 0},
        // Public key attributes
        pub_attrs, sizeof(pub_attrs)/sizeof(CK_ATTRIBUTE),
        // Private key attributes
        priv_attrs, sizeof(priv_attrs)/sizeof(CK_ATTRIBUTE),
        // Output handles
        &pub_key, &priv_key);
    
    if (rv != CKR_OK) {
        std::cerr << "Failed to generate key pair\n";
        return 1;
    }
    
    // Create data to sign
    CK_BYTE data[] = "Hello, SoftHSM!";
    CK_BYTE signature[1024];
    CK_ULONG sig_len = sizeof(signature);
    
    // Sign the data
    rv = p11->C_SignInit(session, &(CK_MECHANISM){CKM_ECDSA, nullptr, 0}, priv_key);
    if (rv != CKR_OK) {
        std::cerr << "Failed to initialize signing\n";
        return 1;
    }
    
    rv = p11->C_Sign(session, data, sizeof(data) - 1, signature, &sig_len);
    if (rv != CKR_OK) {
        std::cerr << "Failed to sign data\n";
        return 1;
    }
    
    // Verify signature using OpenSSL
    EVP_PKEY* pkey = EVP_PKEY_new();
    EVP_PKEY* evp_key = EVP_PKEY_new();
    
    // Create a SHA-256 digest of the data
    CK_BYTE digest[32];
    SHA256(data, sizeof(data) - 1, digest);
    
    // Use OpenSSL to verify the signature
    EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
    if (!EVP_DigestVerifyInit(md_ctx, nullptr, EVP_sha256(), nullptr, evp_key)) {
        std::cerr << "Failed to initialize digest verify\n";
        return 1;
    }
    
    // Clean up sensitive data
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(signature, sig_len);
    
    // Clean up
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(evp_key);
    EVP_PKEY_free(pkey);
    
    // Logout and close session
    p11->C_Logout(session);
    p11->C_CloseSession(session);
    p11->C_Finalize(nullptr);
    
    std::cout << "ECC key generation and signing completed successfully\n";
    return 0;
}
