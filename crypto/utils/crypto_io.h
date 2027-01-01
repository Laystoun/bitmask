/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v2.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 */


////////////////
// Interaction with the encryption module
// The crypto_io.h module implements low-level and high-level implementations
// of the program component interface used to specify encryption algorithms and other flags.
////////////////

#pragma once

#include <array>
#include <ios>
#include <memory>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>
#include <fstream>
#include <sodium.h>
#include <functional>
#include <filesystem>
#include <cstring>

#include "crypto/chacha20/chacha20avx512.hpp"
#include "crypto/utils/cpu/cpu_features.hpp"
#include "crypto/utils/algo_info.hpp"
#include "crypto/utils/auth/auth.hpp"
#include "crypto/utils/name_hide.hpp"
#include "crypto/kuz/kyznechik.h"
#include "crypto/aes/aes_mt.hpp"
#include "../../shell/types.h"
#include "crypto/aes/aes.h"
#include "shell/log/logs.h"
#include "key_utils.h"
#include "ux_render.h"
#include "../pkcs.h"

inline std::filesystem::path from_utf8(const std::string& s) {
    return std::filesystem::path(std::u8string(s.begin(), s.end()));
}

inline std::string to_utf8(const std::filesystem::path& p) {
    const auto u = p.u8string();
    return std::string(u.begin(), u.end());
}

using namespace std;

inline constexpr const uint32_t BASIC_BUFFSIZE = 0x00400000U;

inline void block_x16_symmetry(CryptoAlgorithms alg, unsigned long long ciphertext_size) {
    if (
        alg == CryptoAlgorithms::KYZ_CBC || alg == CryptoAlgorithms::KYZ_ECB ||
        alg == CryptoAlgorithms::AES256_ECB
    ) {
        if(ciphertext_size % 16 != 0) {
            throw std::runtime_error("file size not symmetry (size % 16 != 0);");
        }
    }
};

inline void validate_header(const EncryptFileHeader& h, std::streamsize got) {
    if (got != static_cast<std::streamsize>(sizeof(h)))
        throw std::runtime_error("file too small / corrupted");
    if (std::memcmp(h.magic, "BITMASK", 7) != 0)
        throw std::runtime_error("not a BITMASK file");
    if (h.version != CURRENT_FORMAT_VERSION)
        throw std::runtime_error("unsupported format version (file was made by another bitmask version)");
    if (h.kdf_iterations < 30000 || h.kdf_iterations > 1000000000)
        throw std::runtime_error("bad kdf_iterations in header");
}

struct CryptoActions {
public:
    std::chrono::duration<double> t_read{}, t_mac{}, t_write{};
    
    void print_io_report() const {
        std::cout << "read " << t_read.count() << " s, mac " << t_mac.count()
                  << " s, write " << t_write.count() << " s\n";
    }

    using ProgressDisplay = std::function<void(unsigned long long processed_bytes)>;

    void encrypt_file(CryptoEntry& crypto_entry,
                      CryptoBenchmark& benchmark,
                      const std::vector<uint8_t>& name_block,
                      SecureKey& keys, const uint8_t salt[16],
                      const std::filesystem::path& in_path,
                      const std::filesystem::path& out_path,
                      ProgressDisplay on_progress = nullptr) {
                    
        bool has_out = !out_path.empty();
        std::filesystem::path final_path = has_out
            ? out_path
            : in_path;
                    
        std::filesystem::path work_path = final_path;
        work_path += ".tmp";
        const AlgoInfo* info = algo_info(crypto_entry.crypto_values.algorithm);
        if (!info) throw std::runtime_error("unknown algorithm");
        try {
            ifstream in(in_path, ios::binary);
            if (!in) throw std::runtime_error("'in' file not found.");
                        
            ofstream out(work_path, ios::binary | ios::trunc);
            if (!out) throw std::runtime_error("'out' file create error.");
                        
            EncryptFileHeader header;
            header.algorithm_mode = static_cast<std::uint8_t>(crypto_entry.crypto_values.algorithm);
            header.kdf_iterations = crypto_entry.crypto_values.kdf_iterations;
            std::memcpy(header.salt, salt, sizeof(header.salt));
                        
            switch (crypto_entry.crypto_values.algorithm) {
                case CryptoAlgorithms::KYZ_CBC: {
                    Kyznechik& kyz = std::get<Kyznechik>(crypto_entry.crypto_values.cipher);
                    kyz.cbc_generate_iv();
                    memcpy(header.iv, kyz.cbc_prev_block, sizeof(header.iv));
                    break;
                }
                case CryptoAlgorithms::CHACHA20: {
                    memset(header.iv, 0, sizeof header.iv);
                    randombytes_buf(header.iv, 12);
                    if (auto* cc_avx = std::get_if<ChaCha20AVX>(&crypto_entry.crypto_values.cipher)) {
                        cc_avx->init(keys.enc_key, header.iv);
                    }
                    if (auto* cc_avx512 = std::get_if<ChaCha20AVX512>(&crypto_entry.crypto_values.cipher)) {
                        cc_avx512->init(keys.enc_key, header.iv);
                    }
                    break;
                }
                case CryptoAlgorithms::AES256_ECB: {
                    AES& aes = crypto_entry.crypto_values.cipher.emplace<AES>(keys.enc_key, 32);
                    break;
                }
                default:
                    break;
            }
        
            out.write(reinterpret_cast<char*>(&header), sizeof(header));
        
            std::unique_ptr<Authenticator> mac_state = make_authenticator(
                crypto_entry.crypto_values.algorithm,
                keys, header);
        
            const bool verbose = crypto_entry.crypto_flags.verbose;
            const SimdLevel level = simd_level_from_flags(crypto_entry.crypto_flags);
    
            vector<std::uint8_t> buffer(BASIC_BUFFSIZE);
    
            unsigned long long file_size = 0;
            unsigned long long processed_bytes = 0;
            uint32_t chacha_counter = 1;
    
            if (verbose) file_size = filesystem::file_size(in_path);
            bool is_stream = info->is_stream;
            using clk = std::chrono::steady_clock;
            auto timed = [&](auto& acc, auto&& fn) {
                if (!verbose) {fn(); return; };
                const auto s = clk::now();
                fn();
                acc += clk::now() - s;
            };
            static const std::vector<uint8_t> empty_block = {0, 0};
            const std::vector<uint8_t>& nb = name_block.empty() ? empty_block : name_block;
            bool name_written = false;
            
            while (true) {
                size_t offset = 0;
                if(!name_written) {
                    std::memcpy(buffer.data(), nb.data(), nb.size());
                    offset=nb.size();
                    name_written=true;
                }
                timed(this->t_read, [&]{
                    in.read(reinterpret_cast<char*>(buffer.data()+offset),
                    static_cast<std::streamsize>(buffer.size()-offset));});

                size_t got = static_cast<size_t>(in.gcount());

                if (got==0&&offset==0) break;
            
                size_t read_bytes = offset + got;
                const bool is_last = in.peek() == EOF;
    
                if (is_last && !is_stream) {
                    buffer.resize(read_bytes);
                    pkcspad(buffer);
                    read_bytes = buffer.size();
                }
    
                if (crypto_entry.crypto_flags.verbose) benchmark.start_crypt_region();
    
                switch (crypto_entry.crypto_values.algorithm) {
                    case CryptoAlgorithms::KYZ_ECB: {
                        Kyznechik& kyz = std::get<Kyznechik>(crypto_entry.crypto_values.cipher);
                        kyz.encrypt_blocks(buffer.data(), read_bytes, level);
                        break;
                    }
                    case CryptoAlgorithms::KYZ_CBC: {
                        Kyznechik& kyz = std::get<Kyznechik>(crypto_entry.crypto_values.cipher);
                        for (size_t i = 0; i < read_bytes; i += 16) {
                            kyz.cbc_encrypt_block(buffer.data() + i);
                        }
                        break;
                    }
                    case CryptoAlgorithms::CHACHA20: {
                        auto& c = crypto_entry.crypto_values.cipher;
                        
                        if (auto* cc = std::get_if<ChaCha20>(&c)) {
                            cc->encrypt(keys.enc_key, header.iv, chacha_counter,
                                        buffer.data(), read_bytes, buffer.data());
                            chacha_counter += static_cast<uint32_t>(read_bytes+63)/64;
                        } else if (auto* cc_avx=std::get_if<ChaCha20AVX>(&c)) {
                            cc_avx->crypto(buffer.data(), static_cast<int>(read_bytes));
                        } else if(auto* cc_avx512=std::get_if<ChaCha20AVX512>(&c)) {
                            cc_avx512->crypto(buffer.data(), static_cast<int>(read_bytes));
                        } else {
                            throw std::runtime_error("cipher mismath: file is chacha20");
                        }
                        break;
                    }
                    case CryptoAlgorithms::AES256_ECB: {
                        AES& aes = std::get<AES>(crypto_entry.crypto_values.cipher);
                        aes_encrypt_mt(aes, buffer.data(), buffer.data(), read_bytes/16,level);
                    }
                }
    
                if (crypto_entry.crypto_flags.verbose) benchmark.end_crypt_region(read_bytes);
    
                timed(t_write, [&] { out.write(reinterpret_cast<char*>(buffer.data()), read_bytes); });
                timed(t_mac,   [&] { mac_state->update(buffer.data(), read_bytes); });
    
                processed_bytes += read_bytes;
                
                if (on_progress) {
                    on_progress(processed_bytes);
                }

            }
            const size_t tag_size = mac_state->tag_size();
            
            std::vector<uint8_t> tag(tag_size);
            mac_state->finish(tag.data());
            out.write(reinterpret_cast<char*>(tag.data()), tag_size);
    
            if (in.bad()) throw std::runtime_error("read error");
            out.close();
            if (!out) throw std::runtime_error("write error");
            in.close();
    
            if (!has_out) {
                std::error_code perm_ec;
                filesystem::permissions(in_path, filesystem::perms::owner_write,
                                        filesystem::perm_options::add, perm_ec);
            }
            
            std::error_code ec;
            filesystem::rename(work_path, final_path, ec);
            if (ec) throw std::runtime_error("rename error: " + ec.message());
        } catch(...) {
            error_code ec;
            filesystem::remove(work_path, ec);
            throw;
        }
    }

    void decrypt_file(CryptoEntry& crypto_entry,
                      CryptoBenchmark& benchmark,
                      SecureKey& keys,
                      const std::filesystem::path& in_path,
                      const std::filesystem::path& out_path,
                      const std::filesystem::path& dest_root,
                      ProgressDisplay on_progress = nullptr) {
        bool has_out = !out_path.empty();
        std::filesystem::path final_path = has_out
            ? out_path
            : in_path;

        std::filesystem::path work_path = final_path;
        work_path += ".tmp";

        const bool verbose=crypto_entry.crypto_flags.verbose;
        using clk = std::chrono::steady_clock;
        auto timed = [&](auto& acc, auto&& fn) {
            if (!verbose) {fn(); return; };
            const auto s = clk::now();
            fn();
            acc += clk::now() - s;
        };
        
        unsigned long long total_file_size = std::filesystem::file_size(in_path);
        const AlgoInfo* info = algo_info(crypto_entry.crypto_values.algorithm);
        if(!info) throw std::runtime_error("unknown algorithm");

        EncryptFileHeader header;
        {
            ifstream header_in(in_path, ios::binary);
            if (!header_in) throw std::runtime_error("'header_in' file not found.");
            header_in.read(reinterpret_cast<char*>(&header), sizeof(header));
            if(header_in.gcount() != static_cast<std::streamsize>(sizeof(header)))
                throw std::runtime_error("file to small / corrupted");
            header_in.close();
        }

        if(header.algorithm_mode != static_cast<uint8_t>(crypto_entry.crypto_values.algorithm))
            throw std::runtime_error("--mode mismath");

        auto mac_state = make_authenticator(
            crypto_entry.crypto_values.algorithm,
            keys,
            header
        );

        const size_t tag_size = mac_state->tag_size();

        if (total_file_size < sizeof(EncryptFileHeader) + tag_size)
            throw std::runtime_error("file too small / corrupted.");

        unsigned long long ciphertext_size = 
            total_file_size - sizeof(EncryptFileHeader) - tag_size;

        block_x16_symmetry(crypto_entry.crypto_values.algorithm,
            ciphertext_size);

        bool is_stream = info->is_stream;

        uint8_t salt[16];
        std::memcpy(salt, header.salt, sizeof(salt));

        switch (static_cast<CryptoAlgorithms>(header.algorithm_mode)) {
            case CryptoAlgorithms::KYZ_CBC: {
                Kyznechik& kyz = std::get<Kyznechik>(crypto_entry.crypto_values.cipher);
                std::memcpy(kyz.cbc_prev_block, header.iv, sizeof(header.iv));
                break;
            }
            case CryptoAlgorithms::CHACHA20: {
                if (auto* cc_avx = std::get_if<ChaCha20AVX>(&crypto_entry.crypto_values.cipher)) {
                    cc_avx->init(keys.enc_key, header.iv);
                }
                if (auto* cc_avx512 = std::get_if<ChaCha20AVX512>(&crypto_entry.crypto_values.cipher)) {
                    cc_avx512->init(keys.enc_key, header.iv);
                }
                break;
            }
            case CryptoAlgorithms::AES256_ECB: {
                AES& aes = crypto_entry.crypto_values.cipher.emplace<AES>(keys.enc_key, 32);
                break;
            }
            default:
                break;
        }
        
        // HMAC part
        std::array<uint8_t, MAX_TAG_SIZE> stored_tag;
        {
            ifstream tag_in(in_path, ios::binary);
            tag_in.seekg(static_cast<std::streamoff>(sizeof(header) + ciphertext_size));
            tag_in.read(reinterpret_cast<char*>(stored_tag.data()), sizeof(stored_tag));
        }

        {
            ifstream verify_in(in_path, ios::binary);
            verify_in.seekg(sizeof(header));

            vector<std::uint8_t> vbuf(BASIC_BUFFSIZE);
            unsigned long long remaining = ciphertext_size;

            while (remaining > 0) {
                size_t chunk = static_cast<size_t>(std::min<unsigned long long>(vbuf.size(), remaining));
                timed(this->t_read, [&]{verify_in.read(reinterpret_cast<char*>(vbuf.data()), chunk);});
                timed(this->t_mac, [&] {
                    mac_state->update(
                        vbuf.data(),
                        chunk
                    );
                });
                remaining -= chunk;
            }

            uint8_t computed_tag[32];
            mac_state->finish(computed_tag);

            if (sodium_memcmp(computed_tag, stored_tag.data(), mac_state->tag_size()) != 0) {
                throw std::runtime_error("MAC verification failed: wrong password/key or corrupted file.");
            }
        }

        // decrypt part
        ifstream in(in_path, ios::binary);
        in.seekg(sizeof(header));
        try {
            ofstream out(work_path, ios::binary | ios::trunc);
            if (!out) throw std::runtime_error("'out' file open error.");
    
            const SimdLevel level = simd_level_from_flags(crypto_entry.crypto_flags);
    
            vector<std::uint8_t> buffer(BASIC_BUFFSIZE);
            unsigned long long remaining = ciphertext_size;
            unsigned long long processed_bytes = 0;
            uint32_t chacha_counter = 1;

            std::filesystem::path rel;
            bool first_chunk = true;
    
            while (remaining > 0) {
                size_t read_bytes = static_cast<size_t>(std::min<unsigned long long>(buffer.size(), remaining));
                timed(this->t_read, [&] {in.read(reinterpret_cast<char*>(buffer.data()), read_bytes);});
                if(!in) throw std::runtime_error("read error");
                if (verbose) benchmark.start_crypt_region();
    
                switch (static_cast<CryptoAlgorithms>(header.algorithm_mode)) {
                    case CryptoAlgorithms::KYZ_ECB: {
                        Kyznechik& kyz = std::get<Kyznechik>(crypto_entry.crypto_values.cipher);
                        kyz.decrypt_blocks(buffer.data(), read_bytes, level);
                        break;
                    }
                    case CryptoAlgorithms::KYZ_CBC: {
                        Kyznechik& kyz = std::get<Kyznechik>(crypto_entry.crypto_values.cipher);
                        for (size_t i = 0; i < read_bytes; i += 16) {
                            kyz.cbc_decrypt_block(buffer.data() + i);
                        }
                        break;
                    }
                    case CryptoAlgorithms::CHACHA20: {
                        auto& c = crypto_entry.crypto_values.cipher;
                        if (auto* cc = std::get_if<ChaCha20>(&c))
                        {
                            cc->encrypt(keys.enc_key, header.iv, chacha_counter,
                                        buffer.data(), read_bytes, buffer.data());
                            chacha_counter += static_cast<uint32_t>((read_bytes + 63) / 64);
                        } else if (auto* cc_avx = std::get_if<ChaCha20AVX>(&c)) {
                            cc_avx->crypto(buffer.data(), read_bytes);
                        } else if(auto* cc_avx512 = std::get_if<ChaCha20AVX512>(&c)) {
                            cc_avx512->crypto(buffer.data(), read_bytes);
                        }
                        else {
                            throw std::runtime_error("cipher mismath: file is chacha20");
                        }
                        break;
                    }
                    case CryptoAlgorithms::AES256_ECB: {
                        AES& aes = std::get<AES>(crypto_entry.crypto_values.cipher);
                        aes_decrypt_mt(aes, buffer.data(), buffer.data(), read_bytes/16, level);
                    }
                }
    
                if (verbose) benchmark.end_crypt_region(read_bytes);
    
                remaining -= read_bytes;
    
                if (remaining == 0 && !is_stream) {
                    buffer.resize(read_bytes);
                    pkcsunpad(buffer);
                    read_bytes = buffer.size();
                }

                size_t w_offset = 0;
                if(first_chunk) {
                    w_offset = parse_name_block(buffer.data(), read_bytes, rel);
                    first_chunk=false;
                    // fail early, before writing the whole file
                    if (!has_out && !rel.empty() && filesystem::exists(dest_root / rel))
                        throw std::runtime_error("target exists: " + to_utf8(dest_root / rel));
                }
    
                timed(this->t_write,
                    [&]{out.write(
                        reinterpret_cast<char*>(buffer.data() + w_offset),
                        static_cast<std::streamsize>(read_bytes - w_offset));});
    
                processed_bytes += read_bytes;
                if (on_progress) {
                    on_progress(processed_bytes);
                }
            }
    
            out.close();
            if(!out) throw std::runtime_error("write error");
            in.close();
    
            std::filesystem::path target;
            bool remove_input = false;
            
            if (has_out) {
                target = out_path;
                std::error_code perm_ec;
                filesystem::permissions(target, filesystem::perms::owner_write,
                                        filesystem::perm_options::add, perm_ec);
            } else if (!rel.empty()) {
                target = dest_root / rel;
                if (filesystem::exists(target))
                    throw std::runtime_error("target exists: " + to_utf8(target));
                std::error_code mk_ec;
                if (!target.parent_path().empty())
                    filesystem::create_directories(target.parent_path(), mk_ec);
                if (mk_ec) throw std::runtime_error("mkdir error: " + mk_ec.message());
                remove_input = true;
            } else {
                target = in_path;
                std::error_code perm_ec;
                filesystem::permissions(target, filesystem::perms::owner_write,
                                        filesystem::perm_options::add, perm_ec);
            }
            
            std::error_code ec;
            filesystem::rename(work_path, target, ec);
            if (ec) throw std::runtime_error("rename error: " + ec.message());
            
            if (remove_input) {
                std::error_code del_ec;
                filesystem::remove(in_path, del_ec);
            }
        } catch (...) {
            error_code ec;
            filesystem::remove(work_path, ec);
            throw;
        }
    }
};


/////////////////
// A general function responsible for identifying
// a file or directory and calling the crypto layer
// that performs the remaining MAC tag calculations and the
// underlying file encryption.
/////////////////
inline void encrypt_something(CryptoEntry& crypto_entry) {
    /*   Header the encrypt file:
     *   [
     *       magic-bytes (8 bytes) & version (1 byte) & algorithm-mode (1 byte) &
     *       salt (16 bytes) & kdf-iterations (4 bytes) & iv (16 bytes)
     *   ]
     *   at the end file: MAC-TAG (32 byte)
     */

    std::string password = ask_password_hidden("Password: ");
    auto in_path = from_utf8(crypto_entry.crypto_values.in);
    CryptoActions crypto_action;
    ProgressDisplay progress("Encrypt");
    bool verbose = crypto_entry.crypto_flags.verbose;

    if (filesystem::is_directory(in_path)) {
        int counter = 0;
        CryptoBenchmark benchmark;
        vector<pair<string, string>> skipped;

        array<uint8_t, 32> master_session_secret; 
        fill_session_key(crypto_entry, password, master_session_secret);
        
        if (auto* kyz = std::get_if<Kyznechik>(&crypto_entry.crypto_values.cipher))
            kyz->init();
        
        std::vector<std::filesystem::path> files;
        unsigned long long total_bytes = 0;
        for (auto& entry : filesystem::recursive_directory_iterator(in_path)) {
            if (!entry.is_regular_file()) continue;
            files.push_back(entry.path());
            total_bytes += filesystem::file_size(entry.path());
        }
 
        unsigned long long processed_before_this_file = 0;

        const bool hide = crypto_entry.crypto_flags.hide_name;

        for (auto& path : files) {
            unsigned long long file_size = filesystem::file_size(path);

            SecureKey keys;
            uint8_t salt[16];

        
            derive_multifile_keys(master_session_secret.data(), salt, crypto_entry, keys, nullptr);

            try {
                std::vector<uint8_t> name_block;      // empty => name is not stored
                std::filesystem::path out_path;       // empty => encrypt in place
                if (hide) {
                    name_block = make_name_block(path.lexically_relative(in_path));
                    out_path = unique_short_name(in_path, ".bin");
                }

                crypto_action.encrypt_file(
                    crypto_entry, benchmark, name_block, keys, salt,
                    path, out_path,
                    [&](unsigned long long processed) {
                        unsigned long long overall = processed_before_this_file + processed;
                        int percent = total_bytes > 0
                            ? static_cast<int>(overall * 100 / total_bytes)
                            : 100;
                        progress.set_progress(percent);
                    }
                );

                if (hide) {
                    // original (with its real name) must not stay next to the encrypted copy
                    std::error_code rm_ec;
                    filesystem::permissions(path, filesystem::perms::owner_write,
                                            filesystem::perm_options::add, rm_ec);
                    rm_ec.clear();
                    filesystem::remove(path, rm_ec);
                    if (rm_ec) throw std::runtime_error(
                        "encrypted, but cannot remove original: " + rm_ec.message());
                }
            } catch(std::exception& ex) {
                skipped.push_back(make_pair(to_utf8(path), ex.what()));
                continue;
            }

            processed_before_this_file += file_size;

            if (crypto_entry.crypto_flags.verbose) {
                progress.set_file(to_utf8(path));
            }
        }

        //progress.finish();
        if (hide) remove_empty_dirs(in_path);   // folder structure must disappear too
        std::cout << "\n";
        if (crypto_entry.crypto_flags.verbose) {
            benchmark.print_session_report();
            crypto_action.print_io_report();
        }

        if(skipped.size() >= 1) {
            std::cout << "Skipped: \n\n";
            for(int i = 0; i < skipped.size(); i++) {
                std::cout << skipped[i].first << ": " << skipped[i].second << "\n";
            }
        }
    } else {
        SecureKey keys;
        uint8_t salt[16];

        derive_file_keys(password, crypto_entry.crypto_values.kdf_iterations, salt, crypto_entry, keys);

        CryptoBenchmark benchmark;
        unsigned long long file_size = filesystem::file_size(in_path);

        const bool hide = crypto_entry.crypto_flags.hide_name;
        std::vector<uint8_t> name_block;          // empty => name is not stored
        filesystem::path out;                     // empty => encrypt in place
        if (hide) {
            name_block = make_name_block(in_path.filename());
            out = unique_short_name(in_path.parent_path(), ".bin");
        } else if (!crypto_entry.crypto_values.out.empty()) {
            out = from_utf8(crypto_entry.crypto_values.out);
        }

        crypto_action.encrypt_file(
            crypto_entry, benchmark, name_block, keys, salt, in_path, out,
            [&](unsigned long long processed) {
                int percent = file_size > 0
                    ? static_cast<int>(processed * 100 / file_size)
                    : 100;
                progress.set_progress(percent);
            }
        );

        if (hide) {
            std::error_code rm_ec;
            filesystem::permissions(in_path, filesystem::perms::owner_write,
                                    filesystem::perm_options::add, rm_ec);
            rm_ec.clear();
            filesystem::remove(in_path, rm_ec);
            if (rm_ec) throw std::runtime_error(
                "encrypted to " + to_utf8(out) + ", but cannot remove original: " + rm_ec.message());
        }

        if (crypto_entry.crypto_flags.verbose) {
            std::cout << "\n";
            benchmark.print_session_report();
            crypto_action.print_io_report();
        }
        std::cout << "\n";
    }

    sodium_memzero(&password[0], password.size());
    password.clear();
}

inline void decrypt_something(CryptoEntry& crypto_entry) {
    string password = ask_password_hidden("Password: ");
    const auto in_path = from_utf8(crypto_entry.crypto_values.in);
    CryptoActions crypto_action;
    ProgressDisplay progress("Decrypt");
    bool verbose = crypto_entry.crypto_flags.verbose;

    if (filesystem::is_directory(in_path)) {
        CryptoBenchmark benchmark;
        vector<pair<string, string>> skipped;

        std::array<uint8_t, 32> master_session_secret;
        fill_session_key(crypto_entry, password, master_session_secret);
        if (auto* kyz = std::get_if<Kyznechik>(&crypto_entry.crypto_values.cipher))
            kyz->init();

        std::vector<std::filesystem::path> files;
        unsigned long long total_bytes = 0;
        for (auto& entry : filesystem::recursive_directory_iterator(in_path)) {
            if (!entry.is_regular_file()) continue;
            files.push_back(entry.path());
            total_bytes += filesystem::file_size(entry.path());
        }

        unsigned long long processed_before_this_file = 0;

        for (auto& path : files) {
            unsigned long long file_size = filesystem::file_size(path);
            try {
                EncryptFileHeader header;
                std::streamsize got = 0;
                {
                    ifstream header_in(path, ios::binary);
                    header_in.read(reinterpret_cast<char*>(&header), sizeof(header));
                    got=header_in.gcount();
                }
                validate_header(header, got);
                
                SecureKey keys;
                uint8_t scratch_salt[16];
                derive_multifile_keys(master_session_secret.data(), scratch_salt, crypto_entry, /*mac_key=*/keys, header.salt);
                
                crypto_action.decrypt_file(
                    crypto_entry, benchmark, keys,
                    path, std::filesystem::path {}, in_path,
                    [&](unsigned long long processed) {
                        unsigned long long overall = processed_before_this_file + processed;
                        int percent = total_bytes > 0
                            ? static_cast<int>(overall * 100 / total_bytes)
                            : 100;
                        progress.set_progress(percent);
                    }
                );
            } catch(std::exception& ex) {
                skipped.push_back(make_pair(to_utf8(path), ex.what()));
                continue;
            }

            processed_before_this_file += file_size;

            if (crypto_entry.crypto_flags.verbose) {
                progress.set_file(to_utf8(path));
            }
        }

        //progress.finish();
        cout << "\n";
        if (crypto_entry.crypto_flags.verbose) {
            cout << "\n";
            benchmark.print_session_report();
            crypto_action.print_io_report();
        }

        if(skipped.size() >= 1) {
            cout << "Skipped: \n\n";
            for(int i = 0; i < skipped.size(); i++) {
                cout << skipped[i].first << ": " << skipped[i].second << "\n";
            }
        }
    } else {
        std::streamsize got = 0;
        EncryptFileHeader header;
        {
            ifstream header_in(in_path, ios::binary);
            if (!header_in) throw std::runtime_error("'in' file not found");
            header_in.read(reinterpret_cast<char*>(&header), sizeof(header));
            got=header_in.gcount();
        }

        validate_header(header, got);
        
        SecureKey keys;
        uint8_t scratch_salt[16];
        derive_file_keys(password, header.kdf_iterations, scratch_salt, crypto_entry, /*mac_key=*/keys, header.salt);

        CryptoBenchmark benchmark;
        unsigned long long file_size = filesystem::file_size(in_path);

        crypto_action.decrypt_file(
            crypto_entry, benchmark, keys, in_path,
            std::filesystem::path {}, in_path.parent_path(),
            [&](unsigned long long processed) {
                int percent = file_size > 0
                    ? static_cast<int>(processed * 100 / file_size)
                    : 100;
                progress.set_progress(percent);
            }
        );

        if (crypto_entry.crypto_flags.verbose) {
            benchmark.print_session_report();
            crypto_action.print_io_report();
        }
        cout << "\n";
    }

    sodium_memzero(&password[0], password.size());
    password.clear();
}