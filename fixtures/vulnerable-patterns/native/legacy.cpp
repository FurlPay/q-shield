/* Intentionally vulnerable test fixture for Q-SHIELD pattern rules.
 * Never compiled: the constructs below are lexical samples only. */

#include <stdio.h>
#include <string.h>

struct FlatFilePos {
    int nFile;
    uint32_t nPos;
};

void copy_input(char *input, char *dst, size_t len) {
    char buf[64];
    char stack_buf[len];

    strcpy(buf, input);
    strcat(buf, input);
    sprintf(buf, "%s", input);
    memcpy(dst, input, len);

    printf(input);
    alloca(len);
}

void read_line(void) {
    char buf[16];
    gets(buf);
    scanf("%s", buf);
}

/* Signature/verification cache keyed by concatenated variable-length fields. */
bool CheckCached(const unsigned char *proof, const unsigned char *script, size_t script_len) {
    if (cache.get(proof, script, script_len)) {
        return true;
    }
    bool ok = VerifyFresh(proof, script, script_len);
    cache.set(proof, script, script_len, ok);
    return ok;
}

/* Command built from a wallet name for -walletnotify. */
void RunNotify(const std::string &wallet_name) {
    std::string cmd = std::regex_replace(notify_template, std::regex("%s"), wallet_name);
    std::system(cmd.c_str());
}

void Issue(const std::string &asset, const std::string &issuance_token) {
    if (!check_version(peer_version, MIN_PEER_VERSION)) {
        return;
    }
    ReissueAsset(asset, issuance_token);
}

void Blinding(const unsigned char *value) {
    unsigned char blinding_factor[32];
    Blind(value, blinding_factor);
    CreateRangeProof(value);
    CreateSurjectionProof(value);
}
