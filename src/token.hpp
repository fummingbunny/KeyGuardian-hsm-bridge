#pragma once
#include <algorithm>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <openssl/evp.h>
#include <shared_mutex>
#include <softhsm/pkcs11.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace std;
using U = CK_ULONG;
using B = CK_BYTE;
using Error = runtime_error;
struct Buffer : vector<B> {
  using vector<B>::vector;
  Buffer(const Buffer &) = delete;
  Buffer(Buffer &&) = default;
  ~Buffer() {
    if (size())
      OPENSSL_cleanse(data(), size());
  }
};
inline Buffer msg(string s) { return {s.begin(), s.end()}; }
inline void check(U rv) {
  if (rv) {
    ostringstream s;
    s << "PKCS11 0x" << hex << rv;
    throw Error(s.str());
  }
}
struct Module {
  void *lib = dlopen("libsofthsm2.so", RTLD_NOW);
  CK_FUNCTION_LIST_PTR p = nullptr;
  U slot = 0;
  Module() {
    if (!lib)
      throw Error(dlerror());
    auto get =
        reinterpret_cast<CK_C_GetFunctionList>(dlsym(lib, "C_GetFunctionList"));
    if (!get)
      throw Error("missing PKCS11 entry");
    check(get(&p));
    CK_C_INITIALIZE_ARGS init{};
    init.flags = CKF_OS_LOCKING_OK;
    check(p->C_Initialize(&init));
  }
  void select() {
    U n = 0;
    check(p->C_GetSlotList(1, nullptr, &n));
    vector<U> slots(n);
    check(p->C_GetSlotList(1, slots.data(), &n));
    int found = 0;
    for (auto id : slots) {
      CK_TOKEN_INFO t{};
      check(p->C_GetTokenInfo(id, &t));
      string label((char *)t.label, 32);
      label.resize(label.find_last_not_of(' ') + 1);
      if (label == "KeyGuardian-hsm-bridge" && (t.flags & CKF_TOKEN_INITIALIZED)) {
        slot = id;
        found++;
      }
    }
    if (found != 1)
      throw Error("expected one initialized KeyGuardian-hsm-bridge token");
  }
  ~Module() {
    p->C_Finalize(nullptr);
    dlclose(lib);
  }
};
inline shared_mutex lifecycle;
struct Session {
  CK_FUNCTION_LIST_PTR p;
  U h, slot;
  Session(Module &m) : p(m.p), slot(m.slot) {
    check(p->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr,
                           nullptr, &h));
  }
  Session(const Session &) = delete;
  ~Session() { p->C_CloseSession(h); }
  Buffer attr(U obj, U type) {
    CK_ATTRIBUTE a{type, nullptr, 0};
    check(p->C_GetAttributeValue(h, obj, &a, 1));
    Buffer b(a.ulValueLen);
    a.pValue = b.data();
    check(p->C_GetAttributeValue(h, obj, &a, 1));
    return b;
  }
  U number(U obj, U type) {
    U v = 0;
    CK_ATTRIBUTE a{type, &v, sizeof(v)};
    check(p->C_GetAttributeValue(h, obj, &a, 1));
    return v;
  }
  vector<U> find(string name) {
    CK_ATTRIBUTE a{CKA_LABEL, name.data(), name.size()};
    vector<U> out;
    check(p->C_FindObjectsInit(h, &a, !name.empty()));
    try {
      U obj, n;
      while (true) {
        check(p->C_FindObjects(h, &obj, 1, &n));
        if (!n)
          break;
        out.push_back(obj);
      }
    } catch (...) {
      p->C_FindObjectsFinal(h);
      throw;
    }
    check(p->C_FindObjectsFinal(h));
    return out;
  }
  Buffer randomBytes(U n) {
    Buffer b(n);
    check(p->C_GenerateRandom(h, b.data(), n));
    return b;
  }
  Buffer create(string name, string kind) {
    if (name.empty() || name.size() > 64 ||
        name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstu"
                               "vwxyz0123456789_-") != string::npos)
      throw Error("invalid label");
    if (!find(name).empty())
      throw Error("duplicate label");
    B yes = 1, no = 0;
    auto id = randomBytes(16);
    bool aes = kind == "aes", rsa = kind == "rsa";
    U len = 32, bits = 2048, x, y;
    vector<CK_ATTRIBUTE> priv = {{CKA_TOKEN, &yes, 1},
                                 {CKA_PRIVATE, &yes, 1},
                                 {CKA_SENSITIVE, &yes, 1},
                                 {CKA_EXTRACTABLE, &no, 1},
                                 {CKA_LABEL, name.data(), name.size()},
                                 {CKA_ID, id.data(), id.size()},
                                 {CKA_SIGN, aes ? &no : &yes, 1},
                                 {CKA_DECRYPT, aes ? &yes : &no, 1},
                                 {CKA_UNWRAP, &no, 1},
                                 {CKA_DERIVE, &no, 1}};
    if (aes || kind == "hmac") {
      priv.insert(priv.end(), {{CKA_VALUE_LEN, &len, sizeof(len)},
                               {CKA_ENCRYPT, aes ? &yes : &no, 1},
                               {CKA_WRAP, &no, 1},
                               {CKA_VERIFY, aes ? &no : &yes, 1}});
      CK_MECHANISM m{U(aes ? CKM_AES_KEY_GEN : CKM_GENERIC_SECRET_KEY_GEN),
                     nullptr, 0};
      check(p->C_GenerateKey(h, &m, priv.data(), priv.size(), &x));
    } else {
      if (!rsa && kind != "ecc")
        throw Error("unknown type");
      B curve[] = {6, 8, 42, 134, 72, 206, 61, 3, 1, 7}, exp[] = {1, 0, 1};
      vector<CK_ATTRIBUTE> pub = {{CKA_TOKEN, &yes, 1},
                                  {CKA_LABEL, name.data(), name.size()},
                                  {CKA_ID, id.data(), id.size()},
                                  {CKA_VERIFY, &yes, 1},
                                  {CKA_ENCRYPT, &no, 1},
                                  {CKA_WRAP, &no, 1},
                                  {CKA_DERIVE, &no, 1}};
      if (rsa)
        pub.insert(pub.end(), {{CKA_MODULUS_BITS, &bits, sizeof(bits)},
                               {CKA_PUBLIC_EXPONENT, exp, sizeof(exp)}});
      else
        pub.push_back({CKA_EC_PARAMS, curve, sizeof(curve)});
      CK_MECHANISM m{U(rsa ? CKM_RSA_PKCS_KEY_PAIR_GEN : CKM_EC_KEY_PAIR_GEN),
                     nullptr, 0};
      check(p->C_GenerateKeyPair(h, &m, pub.data(), pub.size(), priv.data(),
                                 priv.size(), &x, &y));
    }
    return msg("created " + name);
  }
  Buffer run(string op, string name, Buffer &data, Buffer &proof) {
    if (op == "info") {
      U n = 0;
      check(p->C_GetMechanismList(slot, nullptr, &n));
      vector<U> ids(n);
      check(p->C_GetMechanismList(slot, ids.data(), &n));
      ostringstream s;
      s << "KeyGuardian-hsm-bridge slot " << slot << " mechanisms (hex)";
      for (U i : ids)
        s << " " << hex << i;
      return msg(s.str());
    }
    if (op == "random") {
      U n = stoul(name);
      if (!n || n > 65536)
        throw Error("size");
      return randomBytes(n);
    }
    if (op == "sha256" || op == "sha3") {
      Buffer d(32);
      if (!EVP_Digest(data.data(), data.size(), d.data(), nullptr,
                      op == "sha3" ? EVP_sha3_256() : EVP_sha256(), nullptr))
        throw Error("digest");
      return d;
    }
    if (op != "list" &&
        (name.empty() || name.size() > 64 ||
         name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrst"
                                "uvwxyz0123456789_-") != string::npos))
      throw Error("invalid label");
    if (op == "generate" || op == "rotate" || op == "delete") {
      unique_lock lock(lifecycle);
      if (op == "generate")
        return create(name, string(data.begin(), data.end()));
      auto objs = find(name);
      if (objs.empty())
        throw Error("missing key");
      if (op == "rotate") {
        U t = number(objs.front(), CKA_KEY_TYPE);
        return create(string(data.begin(), data.end()), t == CKK_RSA  ? "rsa"
                                                        : t == CKK_EC ? "ecc"
                                                        : t == CKK_AES
                                                            ? "aes"
                                                            : "hmac");
      }
      for (U k : objs)
        check(p->C_DestroyObject(h, k));
      return msg("deleted");
    }
    shared_lock lock(lifecycle);
    auto keys = find(op == "list" ? "" : name);
    if (op == "list" || op == "inspect") {
      ostringstream s;
      for (U k : keys) {
        auto label = attr(k, CKA_LABEL);
        s << string(label.begin(), label.end())
          << " class=" << number(k, CKA_CLASS)
          << " type=" << number(k, CKA_KEY_TYPE);
        if (number(k, CKA_CLASS) != CKO_PUBLIC_KEY) {
          s << " sensitive=" << int(attr(k, CKA_SENSITIVE)[0])
            << " extractable=" << int(attr(k, CKA_EXTRACTABLE)[0]);
          CK_ATTRIBUTE a{number(k, CKA_KEY_TYPE) == CKK_RSA
                             ? U(CKA_PRIVATE_EXPONENT)
                             : U(CKA_VALUE),
                         nullptr, 0};
          if (p->C_GetAttributeValue(h, k, &a, 1) == CKR_ATTRIBUTE_SENSITIVE)
            s << " value=blocked";
        }
        s << "\n";
      }
      if (op == "inspect" && keys.empty())
        throw Error("missing key");
      return msg(s.str());
    }
    U key = 0;
    for (U k : keys) {
      U c = number(k, CKA_CLASS);
      if (c == CKO_SECRET_KEY ||
          c == U(op == "verify" || op == "export" ? CKO_PUBLIC_KEY
                                                  : CKO_PRIVATE_KEY)) {
        if (key)
          throw Error("ambiguous label");
        key = k;
      }
    }
    if (!key)
      throw Error("missing key");
    U t = number(key, CKA_KEY_TYPE);
    if (op == "export" && t == CKK_EC)
      return attr(key, CKA_EC_POINT);
    if (op == "encrypt" || op == "decrypt") {
      bool enc = op == "encrypt";
      if (enc && data.size() > 1048576)
        throw Error("size limit");
      if (t != CKK_AES || (!enc && data.size() < 28))
        throw Error("invalid AES input");
      auto iv = enc ? randomBytes(12) : Buffer(data.begin(), data.begin() + 12);
      CK_GCM_PARAMS g{iv.data(), 12, 96, nullptr, 0, 128};
      CK_MECHANISM m{CKM_AES_GCM, &g, sizeof(g)};
      Buffer out(data.size() + 28);
      U n = out.size() - 12;
      if (enc) {
        copy(iv.begin(), iv.end(), out.begin());
        check(p->C_EncryptInit(h, &m, key));
        check(p->C_Encrypt(h, data.data(), data.size(), out.data() + 12, &n));
        n += 12;
      } else {
        check(p->C_DecryptInit(h, &m, key));
        check(p->C_Decrypt(h, data.data() + 12, data.size() - 12, out.data(),
                           &n));
      }
      return Buffer(out.begin(), out.begin() + n);
    }
    if (op != "sign" && op != "verify")
      throw Error("unknown operation");
    CK_RSA_PKCS_PSS_PARAMS params{CKM_SHA256, CKG_MGF1_SHA256, 32};
    CK_MECHANISM m{CKM_ECDSA, nullptr, 0};
    Buffer digest(32);
    B *input = data.data();
    U len = data.size();
    if (t == CKK_GENERIC_SECRET)
      m.mechanism = CKM_SHA256_HMAC;
    else {
      if (t == CKK_RSA)
        m = {CKM_RSA_PKCS_PSS, &params, sizeof(params)};
      else if (t != CKK_EC)
        throw Error("wrong key type");
      if (!EVP_Digest(input, len, digest.data(), nullptr, EVP_sha256(),
                      nullptr))
        throw Error("digest");
      input = digest.data();
      len = 32;
    }
    if (op == "verify") {
      if (proof.empty())
        throw Error("missing signature");
      check(p->C_VerifyInit(h, &m, key));
      check(p->C_Verify(h, input, len, proof.data(), proof.size()));
      return msg("valid");
    }
    Buffer sig(512);
    U n = sig.size();
    check(p->C_SignInit(h, &m, key));
    check(p->C_Sign(h, input, len, sig.data(), &n));
    return Buffer(sig.begin(), sig.begin() + n);
  }
};
