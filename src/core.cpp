// core.cpp — SandBoxie Unlocker 核心逻辑实现
// ========================================================================
// 证书生成 / 驱动服务管理 / SbieDrv.sys 公钥补丁 / .sig 重签 / 还原。
// 所有日志经 sbu::Log（回调）输出 UTF-8 单行文本，与 UI 解耦。
// ========================================================================

#include "core.h"

#include <windows.h>
#include <psapi.h>
#include <bcrypt.h>
#include <cstdarg>
#include <string>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <cctype>
#include <ctime>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <map>
#include <cstdint>

#include "rtcore.h"

namespace sbu {

// ---------------- 常量 ----------------
static const char* SOFTWARE_NAME = "Sandboxie-Plus";

static const BYTE  kEcs1[]   = { 0x45, 0x43, 0x53, 0x31 }; // "ECS1" 特征
static const SIZE_T kEcs1Len = 4;

static const ULONG kEcdsaPublicMagic = 0x31534345; // "ECS1"

// ---------------- 日志（回调，UTF-8 单行） ----------------
static LogFn g_log = nullptr;

void SetLogger(LogFn fn) { g_log = fn; }

static void Log(const char* fmt, ...)
{
    if (!g_log) return;
    char buf[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    g_log(buf);
}

// ---------------- 工具函数 ----------------
static void ThrowIf(NTSTATUS st, const char* what) {
    if (st != 0) throw std::runtime_error(std::string(what) + " (0x" +
        [&]{ char b[16]; snprintf(b, sizeof(b), "%08X", (unsigned)st); return std::string(b); }() + ")");
}

static std::string ToUpper(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(), ::toupper);
    return r;
}

static std::string Hex(const std::vector<BYTE>& d) {
    static const char* h = "0123456789ABCDEF";
    std::string r; r.reserve(d.size() * 2);
    for (BYTE b : d) { r += h[b >> 4]; r += h[b & 0xF]; }
    return r;
}

static std::vector<BYTE> Sha256(const std::vector<BYTE>& data) {
    BCRYPT_ALG_HANDLE hAlg = NULL; BCRYPT_HASH_HANDLE hHash = NULL;
    ThrowIf(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0), "SHA256 open");
    DWORD cbHash = 0, cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)&cbHash, sizeof(cbHash), &cbData, 0);
    std::vector<BYTE> hash(cbHash);
    ThrowIf(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0), "SHA256 create");
    if (!data.empty())
        ThrowIf(BCryptHashData(hHash, (PUCHAR)data.data(), (ULONG)data.size(), 0), "SHA256 hash");
    ThrowIf(BCryptFinishHash(hHash, hash.data(), cbHash, 0), "SHA256 finish");
    BCryptDestroyHash(hHash); BCryptCloseAlgorithmProvider(hAlg, 0);
    return hash;
}

static std::string Base64Encode(const std::vector<BYTE>& data) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        unsigned n = (unsigned)data[i] << 16;
        if (i + 1 < data.size()) n |= (unsigned)data[i + 1] << 8;
        if (i + 2 < data.size()) n |= (unsigned)data[i + 2];
        out += tbl[(n >> 18) & 63];
        out += tbl[(n >> 12) & 63];
        out += (i + 1 < data.size()) ? tbl[(n >> 6) & 63] : '=';
        out += (i + 2 < data.size()) ? tbl[n & 63] : '=';
    }
    return out;
}

static void HexDump(const BYTE* buf, SIZE_T len) {
    std::string s;
    char tmp[8];
    for (SIZE_T i = 0; i < len; i++) {
        snprintf(tmp, sizeof(tmp), "%02X ", buf[i]);
        s += tmp;
        if ((i + 1) % 16 == 0) { Log("    %s", s.c_str()); s.clear(); }
    }
    if (!s.empty()) Log("    %s", s.c_str());
}

// ---------------- 密钥生成 / 签名 (CNG) ----------------
static void GenerateKeyPair(std::vector<BYTE>& privBlob, std::vector<BYTE>& pubBlob) {
    BCRYPT_ALG_HANDLE hAlg = NULL; BCRYPT_KEY_HANDLE hKey = NULL;
    ThrowIf(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0), "keygen open");
    ThrowIf(BCryptGenerateKeyPair(hAlg, &hKey, 256, 0), "keygen gen");
    ThrowIf(BCryptFinalizeKeyPair(hKey, 0), "keygen finalize");

    DWORD cb = 0;
    BCryptExportKey(hKey, NULL, BCRYPT_ECCPRIVATE_BLOB, NULL, 0, &cb, 0);
    privBlob.resize(cb);
    ThrowIf(BCryptExportKey(hKey, NULL, BCRYPT_ECCPRIVATE_BLOB, privBlob.data(), cb, &cb, 0), "keygen export priv");
    BCryptExportKey(hKey, NULL, BCRYPT_ECCPUBLIC_BLOB, NULL, 0, &cb, 0);
    pubBlob.resize(cb);
    ThrowIf(BCryptExportKey(hKey, NULL, BCRYPT_ECCPUBLIC_BLOB, pubBlob.data(), cb, &cb, 0), "keygen export pub");

    BCryptDestroyKey(hKey); BCryptCloseAlgorithmProvider(hAlg, 0);
}

static std::vector<BYTE> SignDigest(const std::vector<BYTE>& privBlob, const std::vector<BYTE>& digest) {
    BCRYPT_ALG_HANDLE hAlg = NULL; BCRYPT_KEY_HANDLE hKey = NULL;
    ThrowIf(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0), "sign open");
    ThrowIf(BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPRIVATE_BLOB, &hKey,
        (PUCHAR)privBlob.data(), (ULONG)privBlob.size(), 0), "sign import");
    DWORD cbSig = 0;
    ThrowIf(BCryptSignHash(hKey, NULL, (PUCHAR)digest.data(), (ULONG)digest.size(), NULL, 0, &cbSig, 0), "sign size");
    std::vector<BYTE> sig(cbSig);
    ThrowIf(BCryptSignHash(hKey, NULL, (PUCHAR)digest.data(), (ULONG)digest.size(), sig.data(), cbSig, &cbSig, 0), "sign");
    BCryptDestroyKey(hKey); BCryptCloseAlgorithmProvider(hAlg, 0);
    return sig;
}

// ---------------- 本机 SMBIOS UUID（与驱动 InitFwUuid 一致） ----------------
static std::string GetLocalUUID() {
    UINT size = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    if (size == 0) return "";
    std::vector<BYTE> buf(size);
    if (GetSystemFirmwareTable('RSMB', 0, buf.data(), size) == 0) return "";
    if (buf.size() < 8) return "";

    BYTE* p = buf.data() + 8;
    BYTE* end = buf.data() + size;

    while (p + 4 <= end) {
        BYTE type = p[0];
        BYTE len = p[1];
        if (len < 4) break;
        if (type == 1 && len >= 0x19) {
            BYTE* raw = p + 8;
            bool allZero = true, allOne = true;
            for (int i = 0; i < 16; i++) {
                if (raw[i] != 0x00) allZero = false;
                if (raw[i] != 0xFF) allOne = false;
            }
            if (allZero || allOne) break;

            BYTE u[16];
            u[0]=raw[3]; u[1]=raw[2]; u[2]=raw[1]; u[3]=raw[0];
            u[4]=raw[5]; u[5]=raw[4];
            u[6]=raw[7]; u[7]=raw[6];
            for (int i = 8; i < 16; i++) u[i] = raw[i];

            char b[64];
            sprintf_s(b, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                u[0],u[1],u[2],u[3], u[4],u[5], u[6],u[7], u[8],u[9], u[10],u[11],u[12],u[13],u[14],u[15]);
            return b;
        }
        p += len;
        while (p + 1 < end && !(p[0] == 0 && p[1] == 0)) p++;
        p += 2;
    }
    return "";
}

// ---------------- 证书生成（固定 PERSONAL-<level>，HWID 节点锁定） ----------------
static std::vector<std::string> OptionsForLevel(const std::string& lv) {
    std::string u = ToUpper(lv);
    if (u == "HUGE" || u == "MAX" || u == "ETERNAL") return { "SBOX", "EBOX", "NETI", "DESK" };
    if (u == "ADVANCED")  return { "SBOX", "EBOX", "NETI" };
    if (u == "ADVANCED1") return { "SBOX", "EBOX" };
    return { "SBOX" }; // STANDARD / STANDARD2 / 其它
}

static std::string BuildCertificate(const std::string& name, const std::string& level,
                                    long long days, const std::string& hwid,
                                    const std::vector<BYTE>& privBlob, bool bom)
{
    std::vector<std::string> lines;
    lines.push_back("NAME: " + name);

    time_t now = time(nullptr); std::tm t; gmtime_s(&t, &now);
    char dbuf[64];
    snprintf(dbuf, sizeof(dbuf), "%02d.%02d.%04d+%lld", t.tm_mday, t.tm_mon + 1, t.tm_year + 1900, days);
    lines.push_back("DATE: " + std::string(dbuf));

    lines.push_back("TYPE: PERSONAL-" + ToUpper(level));

    auto options = OptionsForLevel(level);
    if (!options.empty()) {
        std::string o;
        for (size_t i = 0; i < options.size(); i++) { if (i) o += ", "; o += options[i]; }
        lines.push_back("OPTIONS: " + o);
    }
    lines.push_back("HWID: " + hwid);
    lines.push_back("SOFTWARE: " + std::string(SOFTWARE_NAME));

    // 哈希（SIGNATURE 不参与）
    std::vector<BYTE> input;
    for (auto& ln : lines) {
        size_t pos = ln.find(':');
        std::string nm = ln.substr(0, pos); while (!nm.empty() && (nm.back()==' '||nm.back()=='\t')) nm.pop_back();
        std::string vl = ln.substr(pos + 1); size_t s=vl.find_first_not_of(" \t"); if (s!=std::string::npos) vl = vl.substr(s); else vl="";
        input.insert(input.end(), nm.begin(), nm.end());
        input.insert(input.end(), vl.begin(), vl.end());
    }
    std::vector<BYTE> digest = Sha256(input);
    std::vector<BYTE> sig = SignDigest(privBlob, digest);

    std::string text;
    for (auto& ln : lines) text += ln + "\r\n";
    text += "SIGNATURE: " + Base64Encode(sig) + "\r\n";
    if (bom) text = "\xEF\xBB\xBF" + text;
    return text;
}

static uint64_t GetDriverBase(const char* name)
{
    LPVOID drivers[1024];
    DWORD cb = 0;
    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &cb)) return 0;
    int n = (int)(cb / sizeof(LPVOID));
    char buf[MAX_PATH];
    for (int i = 0; i < n; i++) {
        if (!drivers[i]) continue;
        if (GetDeviceDriverBaseNameA(drivers[i], buf, sizeof(buf)) && _stricmp(buf, name) == 0)
            return (uint64_t)drivers[i];
    }
    return 0;
}

// ---------------- PE 映像解析（SbieDrv / ntoskrnl） ----------------
struct PeSectionInfo {
    char     name[9] = { 0 };
    uint32_t rva = 0;
    uint32_t vsize = 0;
    uint32_t chars = 0;

    bool readable()   const { return (chars & IMAGE_SCN_MEM_READ) != 0; }
    bool writable()   const { return (chars & IMAGE_SCN_MEM_WRITE) != 0; }
    bool executable() const { return (chars & IMAGE_SCN_MEM_EXECUTE) != 0; }
};

struct PeImageInfo {
    uint32_t sizeOfImage = 0;
    std::vector<PeSectionInfo> sections;

    const PeSectionInfo* findSection(uint64_t rva) const {
        for (const auto& s : sections) {
            if (rva >= s.rva && rva < (uint64_t)s.rva + s.vsize) return &s;
        }
        return nullptr;
    }
};

// 从内存中的 PE 映像读取段表（不依赖固定大小的 PE 头缓冲区，ntoskrnl 段数较多）
static bool ReadPeImageInfo(const rtcore::RTCore& drv, uint64_t baseVa, PeImageInfo& out, bool logSections)
{
    out.sections.clear();
    out.sizeOfImage = 0;

    IMAGE_DOS_HEADER dos = { 0 };
    try { drv.read_va(baseVa, &dos, sizeof(dos)); }
    catch (const std::exception& e) { Log("    [!] read_va(PE头) 失败: %s", e.what()); return false; }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        Log("    [!] MZ 签名不匹配: e_magic=0x%04X (期望 0x5A4D)", dos.e_magic);
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x2000) {
        Log("    [!] 无效的 e_lfanew: 0x%08X", dos.e_lfanew);
        return false;
    }

    BYTE ntHdr[4 + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD)] = { 0 };
    try { drv.read_va(baseVa + dos.e_lfanew, ntHdr, sizeof(ntHdr)); }
    catch (const std::exception& e) { Log("    [!] read_va(NT头) 失败: %s", e.what()); return false; }

    DWORD sig = 0; memcpy(&sig, ntHdr, 4);
    if (sig != IMAGE_NT_SIGNATURE) {
        Log("    [!] PE 签名不匹配: e_lfanew=0x%08X, Sig=0x%08X", dos.e_lfanew, sig);
        return false;
    }
    IMAGE_FILE_HEADER fh; memcpy(&fh, ntHdr + 4, sizeof(fh));
    WORD optMagic = 0; memcpy(&optMagic, ntHdr + 4 + sizeof(IMAGE_FILE_HEADER), sizeof(optMagic));
    if (optMagic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        Log("    [!] 不是 PE32+ 映像 (magic=0x%04X)", optMagic);
        return false;
    }
    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) {
        Log("    [!] 段表数量异常: %u", fh.NumberOfSections);
        return false;
    }

    uint64_t optOff = baseVa + dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER);
    DWORD sizeOfImage = 0;
    try { drv.read_va(optOff + 56, &sizeOfImage, sizeof(sizeOfImage)); } // PE32+ OptionalHeader.SizeOfImage
    catch (const std::exception& e) { Log("    [!] 读取 SizeOfImage 失败: %s", e.what()); return false; }
    out.sizeOfImage = sizeOfImage;

    if (logSections) Log("    段表 (%u 个):", (unsigned)fh.NumberOfSections);

    uint64_t secTabOff = optOff + fh.SizeOfOptionalHeader;
    for (WORD i = 0; i < fh.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER sh;
        try { drv.read_va(secTabOff + (uint64_t)i * sizeof(sh), &sh, sizeof(sh)); }
        catch (const std::exception& e) { Log("    [!] 读取段表[%u]失败: %s", i, e.what()); return false; }
        PeSectionInfo si;
        memcpy(si.name, sh.Name, 8);
        si.rva = sh.VirtualAddress;
        si.vsize = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        si.chars = sh.Characteristics;
        out.sections.push_back(si);
        if (logSections) {
            Log("      [%u] %-8s VA=+0x%05X VSize=0x%05X Chars=0x%08X%s",
                i, si.name, si.rva, si.vsize, si.chars,
                si.writable() ? " (可写)" : (si.readable() ? " (只读)" : ""));
        }
    }
    return !out.sections.empty() && out.sizeOfImage != 0;
}

// ---------------- ECC P-256 公钥特征识别 ----------------
// BCRYPT_ECCPUBLIC_BLOB (P-256): "ECS1" | cbKey=0x20 | X[32] | Y[32]，共 72 字节
static bool IsP256Coordinate(const BYTE* c)
{
    static const BYTE kP[32] = {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };
    bool nonzero = false;
    for (int i = 0; i < 32; i++) if (c[i] != 0) { nonzero = true; break; }
    if (!nonzero) return false;
    for (int i = 0; i < 32; i++) {
        if (c[i] < kP[i]) return true;
        if (c[i] > kP[i]) return false;
    }
    return false; // 等于 p 不合法
}

static bool IsValidEccPublicBlob(const BYTE* b, size_t len)
{
    if (len < 72) return false;
    uint32_t magic = 0, cbKey = 0;
    memcpy(&magic, b, 4);
    memcpy(&cbKey, b + 4, 4);
    if (magic != 0x31534345u || cbKey != 0x20u) return false;
    return IsP256Coordinate(b + 8) && IsP256Coordinate(b + 40);
}

static bool FindBlobOffsetInBuffer(const BYTE* buf, size_t len, size_t& outOff)
{
    if (len < 72) return false;
    for (size_t i = 0; i + 72 <= len; i++) {
        if (buf[i] == 0x45 && buf[i + 1] == 0x43 && buf[i + 2] == 0x53 && buf[i + 3] == 0x31 &&
            IsValidEccPublicBlob(buf + i, len - i)) {
            outOff = i;
            return true;
        }
    }
    return false;
}

// 扫描所有可读段（包括只读的 .rdata）：新版 Sandboxie 将公钥放进了 .rdata
static bool FindPublicKeyInImage(const rtcore::RTCore& drv, uint64_t baseVa, const PeImageInfo& img,
                                 uint64_t& keyVa, PeSectionInfo& keySec)
{
    for (const auto& s : img.sections) {
        if (!s.readable() || s.vsize < 72) continue;
        if (s.vsize > 64u * 1024u * 1024u) continue; // 防御异常的段大小

        std::vector<BYTE> buf(s.vsize);
        try { drv.read_va(baseVa + s.rva, buf.data(), buf.size()); }
        catch (const std::exception& e) { Log("    [!] 读取段 %s 失败: %s", s.name, e.what()); continue; }

        size_t off = 0;
        if (!FindBlobOffsetInBuffer(buf.data(), buf.size(), off)) continue;

        keyVa = baseVa + s.rva + off;
        keySec = s;
        Log("[+]     在段 %-8s 找到 ECS1 公钥 (RVA=0x%X, VA=0x%llX, 段属性=0x%08X%s)",
            s.name, s.rva + (uint32_t)off, (unsigned long long)keyVa, s.chars,
            s.writable() ? ", 可写" : ", 只读");
        return true;
    }
    return false;
}

// ---------------- 定位内核 PTE 基址变量（MmPteBase） ----------------
// Windows x64 通过一块自映射区域访问页表：PTE_VA = MmPteBase + ((VA >> 9) & mask)。
// 旧内核该基址固定为 0xFFFFF68000000000；1709+ 内核将基址存于 ntoskrnl 的全局变量中
// （随 KASLR 随机化），代码中以 `mov r64,[rip+MmPteBase]` 引用。这里通过特征扫描找到该变量，
// 再读取其运行时值，避免写死常量。
struct PteBaseCandidate {
    uint64_t varRva = 0;
    uint64_t mask = 0;
    int      hits = 0;
};

// 在代码缓冲区中寻找内联的 MiGetPteAddress 序列：
//   mov  reg, [rip+MmPteBase]
//   shr  reg2, 9
//   movabs reg3, 0x7FFFFFFFF8 (或 0x7FFFFFFFFFF8)
//   and  reg2, reg3
//   add  reg2, reg
//   ... 随后再次 mov reg, [rip+MmPteBase]
static void ScanCodeBufferForPteBaseRefs(uint32_t secRva, const BYTE* buf, size_t n,
                                         const PeImageInfo& img,
                                         std::map<uint64_t, PteBaseCandidate>& tally)
{
    for (size_t i = 0; i + 7 <= n; i++) {
        if ((buf[i] & 0xF8) != 0x48 || buf[i + 1] != 0x8B || (buf[i + 2] & 0xC7) != 0x05) continue;
        int32_t disp = 0; memcpy(&disp, buf + i + 3, 4);
        int64_t target = (int64_t)secRva + (int64_t)i + 7 + disp;
        if (target < 0 || target >= (int64_t)img.sizeOfImage) continue;
        const PeSectionInfo* ts = img.findSection((uint64_t)target);
        // MmPteBase 是运行时可写全局变量，位于 .data / ALMOSTRO / INITDATA 等可写初始化段，
        // 不可能位于 const 的 .rdata 段；这一条同时可过滤掉代码字节巧合形成的伪候选。
        if (!ts || ts->executable() || !ts->readable() || !ts->writable()) continue;

        size_t end = (std::min)(n, i + 0xC0);
        bool hasShr9 = false, hasMask = false, hasSecond = false;
        uint64_t maskVal = 0;

        for (size_t j = i + 4; j + 10 <= end; j++) {
            // shr r64, 9 : REX.W C1 /5 09
            if ((buf[j] & 0xF8) == 0x48 && buf[j + 1] == 0xC1 &&
                (buf[j + 2] & 0xF8) == 0xE8 && buf[j + 3] == 0x09) {
                hasShr9 = true;
            }
            // movabs r64, imm64 : REX.W B8+rd
            if ((buf[j] & 0xF8) == 0x48 && (buf[j + 1] & 0xF8) == 0xB8) {
                uint64_t imm = 0; memcpy(&imm, buf + j + 2, 8);
                if (imm == 0x7FFFFFFFF8ULL || imm == 0x7FFFFFFFFFF8ULL) {
                    hasMask = true; maskVal = imm;
                }
            }
        }
        if (!hasShr9 || !hasMask) continue;

        for (size_t j = i + 7; j + 7 <= end; j++) {
            if ((buf[j] & 0xF8) == 0x48 && buf[j + 1] == 0x8B && (buf[j + 2] & 0xC7) == 0x05) {
                int32_t d2 = 0; memcpy(&d2, buf + j + 3, 4);
                int64_t t2 = (int64_t)secRva + (int64_t)j + 7 + d2;
                if (t2 == target) { hasSecond = true; break; }
            }
        }
        if (!hasSecond) continue;

        PteBaseCandidate& c = tally[(uint64_t)target];
        c.varRva = (uint64_t)target;
        c.mask = maskVal;
        c.hits++;
    }
}

static bool DiscoverPteBase(const rtcore::RTCore& drv, uint64_t kernelBase, const PeImageInfo& kimg,
                            uint64_t& pteBase, uint64_t& pteMask)
{
    std::map<uint64_t, PteBaseCandidate> tally;

    auto pickCandidate = [&](uint64_t& outBase, uint64_t& outMask) -> bool {
        std::vector<PteBaseCandidate> v;
        for (const auto& kv : tally) v.push_back(kv.second);
        std::sort(v.begin(), v.end(), [](const PteBaseCandidate& a, const PteBaseCandidate& b) {
            return a.hits > b.hits;
        });
        for (const auto& c : v) {
            const PeSectionInfo* ts = kimg.findSection(c.varRva);
            if (!ts || !ts->readable() || !ts->writable()) continue;
            uint64_t val = 0;
            try { drv.read_va(kernelBase + c.varRva, &val, 8); }
            catch (...) { continue; }
            // MmPteBase 应是指向内核地址空间、页对齐的指针
            if (val < 0xFFFF800000000000ULL || val > 0xFFFFFFFFFFFF0000ULL || (val & 0xFFF) != 0)
                continue;
            outBase = val; outMask = c.mask;
            Log("[+]     已定位 PTE 基址变量: ntoskrnl+0x%llX (命中 %d 次, mask=0x%llX) -> 运行时值 0x%llX",
                (unsigned long long)c.varRva, c.hits, (unsigned long long)c.mask, (unsigned long long)val);
            return true;
        }
        return false;
    };

    // 先扫描 .text（MmPteBase 引用在该段中）；找不到再扫其余可执行段
    std::vector<const PeSectionInfo*> order;
    for (const auto& s : kimg.sections) {
        if (!s.executable() || !s.readable() || s.vsize == 0 || s.vsize > 64u * 1024u * 1024u) continue;
        order.push_back(&s);
    }
    std::sort(order.begin(), order.end(), [](const PeSectionInfo* a, const PeSectionInfo* b) {
        bool at = (_stricmp(a->name, ".text") == 0), bt = (_stricmp(b->name, ".text") == 0);
        if (at != bt) return at > bt;
        return a->rva < b->rva;
    });

    for (const PeSectionInfo* s : order) {
        Log("[.]     扫描 ntoskrnl 段 %s (0x%X 字节) 以定位 PTE 基址...", s->name, s->vsize);
        std::vector<BYTE> buf(s->vsize);
        try { drv.read_va(kernelBase + s->rva, buf.data(), buf.size()); }
        catch (const std::exception& e) { Log("    [!] 读取 ntoskrnl 段 %s 失败: %s", s->name, e.what()); continue; }
        ScanCodeBufferForPteBaseRefs(s->rva, buf.data(), buf.size(), kimg, tally);
        if (pickCandidate(pteBase, pteMask)) return true;
    }
    return false;
}

// ---------------- 通过 PTE 临时放开只读页写保护 ----------------
struct ThreadAffinityGuard {
    bool       saved = false;
    DWORD_PTR  oldMask = 0;
    ThreadAffinityGuard() {
        DWORD cpu = GetCurrentProcessorNumber();
        if (cpu < sizeof(DWORD_PTR) * 8) {
            DWORD_PTR prev = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << cpu);
            if (prev != 0) { saved = true; oldMask = prev; }
        }
    }
    ~ThreadAffinityGuard() {
        if (saved) SetThreadAffinityMask(GetCurrentThread(), oldMask);
    }
};

// 顺序访问 64MB（16384 个 4KB 页）以淘汰当前 CPU 的 4K TLB 项，
// 防止 PTE 改成可写后仍命中旧的只读 TLB 项而触发内核只读写保护蓝屏。
static void ThrashTlb4K()
{
    const SIZE_T kSize = 64ULL * 1024 * 1024;
    void* mem = VirtualAlloc(NULL, kSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { Log("[!] TLB 淘汰缓冲区申请失败，跳过 TLB 淘汰"); return; }
    volatile BYTE* p = (volatile BYTE*)mem;
    for (SIZE_T off = 0; off < kSize; off += 4096)
        p[off] = (BYTE)(off >> 12);
    volatile unsigned __int64 sink = 0;
    for (SIZE_T off = 0; off < kSize; off += 4096)
        sink += p[off];
    (void)sink;
    VirtualFree(mem, 0, MEM_RELEASE);
}

// 向位于只读段（.rdata）的公钥写入新值：
//   1. 找到 MmPteBase → 计算公钥所在页的 PTE 地址
//   2. 置 PTE.RW=1，淘汰当前 CPU 的相关 TLB 项
//   3. 通过 RTCore64 的 VA 写写入新公钥并读回校验
//   4. 无论成功失败都把 PTE 恢复为只读
static bool WriteKeyToReadOnlySection(rtcore::RTCore& drv, uint64_t keyVa,
                                      const std::vector<BYTE>& newKey, const BYTE* origKey)
{
    if ((keyVa & 0xFFF) + 72 > 0x1000) {
        Log("[-] 公钥跨越页边界（页内偏移 0x%llX），当前实现不支持", (unsigned long long)(keyVa & 0xFFF));
        return false;
    }
    uint64_t kbase = 0;
    static const char* kKernelNames[] = { "ntoskrnl.exe", "ntkrnlmp.exe", "ntkrnlpa.exe", "nt" };
    for (auto* n : kKernelNames) { kbase = GetDriverBase(n); if (kbase) break; }
    if (!kbase) { Log("[-] 未找到内核映像 ntoskrnl 基址，无法定位 PTE"); return false; }
    Log("[.]     内核映像基址 VA: 0x%llX", (unsigned long long)kbase);

    PeImageInfo kimg;
    if (!ReadPeImageInfo(drv, kbase, kimg, false)) { Log("[-] 解析 ntoskrnl PE 头失败"); return false; }

    uint64_t pteBase = 0, pteMask = 0;
    if (!DiscoverPteBase(drv, kbase, kimg, pteBase, pteMask)) {
        // 旧版内核没有 MmPteBase 变量，使用经典固定 PTE 基址
        pteBase = 0xFFFFF68000000000ULL;
        pteMask = 0x7FFFFFFFF8ULL;
        Log("[!]     未通过特征定位到 PTE 基址变量，回退到经典固定 PTE 基址 0x%llX", (unsigned long long)pteBase);
    }

    uint64_t pteVa = pteBase + ((keyVa >> 9) & pteMask);
    Log("[.]     公钥所在页 PTE VA: 0x%llX", (unsigned long long)pteVa);

    uint64_t pte = 0;
    try { drv.read_va(pteVa, &pte, 8); }
    catch (const std::exception& e) { Log("[-] 读取 PTE 失败: %s", e.what()); return false; }
    Log("[.]     原 PTE: 0x%016llX", (unsigned long long)pte);
    if (!(pte & 1ULL)) { Log("[-] PTE 无效 (present=0)，中止写入以避免蓝屏"); return false; }
    if (pte & (1ULL << 7)) { Log("[-] 目标页使用大页映射 (PS=1)，当前实现不支持"); return false; }
    if (((pte >> 12) & 0xFFFFFFFFFFFULL) == 0) { Log("[-] PTE 的 PFN 为 0，中止写入"); return false; }

    const uint32_t origLow = (uint32_t)(pte & 0xFFFFFFFFULL);
    bool modifiedPte = false;
    if ((origLow & 2u) == 0) {
        const uint32_t newLow = origLow | 2u;
        try {
            drv.write_u32(pteVa, newLow);
            uint32_t chk = drv.read_u32(pteVa);
            if (chk != newLow) { Log("[-] 修改 PTE 后校验失败 (0x%08X != 0x%08X)", chk, newLow); return false; }
        } catch (const std::exception& e) { Log("[-] 修改 PTE 失败: %s", e.what()); return false; }
        modifiedPte = true;
        Log("[+]     PTE 已临时标记为可写 (RW=1)");
    } else {
        Log("[.]     PTE 本身已可写，无需修改");
    }

    bool ok = false;
    {
        // 绑定当前 CPU：TLB 淘汰和随后的写入必须在同一个 CPU 上执行
        ThreadAffinityGuard pin;
        ThrashTlb4K();
        try {
            for (size_t i = 0; i < newKey.size(); i += 4) {
                uint32_t v = 0; memcpy(&v, newKey.data() + i, 4);
                drv.write_u32(keyVa + i, v);
            }
            BYTE chk[72] = { 0 };
            drv.read_va(keyVa, chk, 72);
            if (memcmp(chk, newKey.data(), 72) == 0) ok = true;
            else Log("[-] 写入后读回校验不一致");
        } catch (const std::exception& e) {
            Log("[-] 写入只读页失败: %s", e.what());
        }
        if (!ok) {
            // 写失败时尽量把原公钥写回去
            try {
                for (size_t i = 0; i < 72; i += 4) {
                    uint32_t v = 0; memcpy(&v, origKey + i, 4);
                    drv.write_u32(keyVa + i, v);
                }
            } catch (...) {}
        }
    }

    if (modifiedPte) {
        try {
            drv.write_u32(pteVa, origLow);
            uint32_t chk = drv.read_u32(pteVa);
            if (chk != origLow) Log("[!] 还原 PTE 校验不一致: 0x%08X != 0x%08X", chk, origLow);
            else Log("[+]     PTE 已恢复为只读");
        } catch (const std::exception& e) {
            Log("[!] 还原 PTE 失败: %s", e.what());
        }
    }
    return ok;
}

// ---------------- 驱动服务：检查 / 创建 / 启动 ----------------
static std::string FindDriverFile()
{
    char exe[MAX_PATH]; GetModuleFileNameA(NULL, exe, MAX_PATH);
    std::string dir = exe; dir = dir.substr(0, dir.find_last_of("\\/"));
    std::vector<std::string> cands = {
        dir + "\\RTCore64.sys",                         // exe 同目录
    };
    for (auto& c : cands)
        if (GetFileAttributesA(c.c_str()) != INVALID_FILE_ATTRIBUTES) return c;
    return "";
}

static bool EnsureRtCoreDriver()
{
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCM) { Log("[-] OpenSCManager 失败 (%lu)", GetLastError()); return false; }

    std::string ourDrvPath = FindDriverFile();
    if (ourDrvPath.empty()) { Log("[-] 未找到 RTCore64.sys"); CloseServiceHandle(hSCM); return false; }
    // 归一化为小写、去掉扩展名前的目录差异，便于比较
    std::string ourNorm = ourDrvPath;
    std::transform(ourNorm.begin(), ourNorm.end(), ourNorm.begin(), ::tolower);

    SC_HANDLE hSvc = OpenServiceA(hSCM, "RTCore64", SERVICE_ALL_ACCESS);
    if (!hSvc) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            Log("[.] 服务不存在，从 %s 创建...", ourDrvPath.c_str());
            hSvc = CreateServiceA(hSCM, "RTCore64", "RTCore64", SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                ourDrvPath.c_str(), NULL, NULL, NULL, NULL, NULL);
            if (!hSvc) { Log("[-] CreateService 失败 (%lu)", GetLastError()); CloseServiceHandle(hSCM); return false; }
        } else {
            Log("[-] OpenService 失败 (%lu)", GetLastError());
            CloseServiceHandle(hSCM);
            return false;
        }
    } else {
        // 服务已存在：检查二进制路径是否指向我们的 RTCore64.sys
        DWORD need = 0;
        QueryServiceConfigA(hSvc, NULL, 0, &need);
        std::vector<BYTE> cfgBuf(need > 0 ? need : 4096);
        LPQUERY_SERVICE_CONFIGA cfg = (LPQUERY_SERVICE_CONFIGA)cfgBuf.data();
        if (QueryServiceConfigA(hSvc, cfg, (DWORD)cfgBuf.size(), &need) && cfg->lpBinaryPathName) {
            std::string existing = cfg->lpBinaryPathName;
            if (existing.rfind("\\??\\", 0) == 0) existing = existing.substr(4);
            std::string existingNorm = existing;
            std::transform(existingNorm.begin(), existingNorm.end(), existingNorm.begin(), ::tolower);
            if (existingNorm != ourNorm) {
                Log("[!] 已有 RTCore64 服务指向 %s（可能是 MSI Afterburner）", existing.c_str());
                Log("[.]     停止旧服务并改指向 %s...", ourDrvPath.c_str());
                SERVICE_STATUS st = { 0 };
                if (QueryServiceStatus(hSvc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
                    ControlService(hSvc, SERVICE_CONTROL_STOP, &st);
                    for (int i = 0; i < 50; i++) {
                        Sleep(100);
                        if (QueryServiceStatus(hSvc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
                    }
                }
                if (!ChangeServiceConfigA(hSvc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                    ourDrvPath.c_str(), NULL, NULL, NULL, NULL, NULL, NULL)) {
                    Log("[-] ChangeServiceConfig 失败 (%lu)", GetLastError());
                    CloseServiceHandle(hSvc); CloseServiceHandle(hSCM);
                    return false;
                }
                Log("[+]     已将服务二进制路径改为我们的 RTCore64.sys");
            } else {
                Log("[+] 已有 RTCore64 服务指向相同文件，无需修改");
            }
        }
    }

    SERVICE_STATUS ss = { 0 };
    if (!QueryServiceStatus(hSvc, &ss)) {
        Log("[-] QueryServiceStatus 失败 (%lu)", GetLastError());
        CloseServiceHandle(hSvc); CloseServiceHandle(hSCM);
        return false;
    }
    if (ss.dwCurrentState == SERVICE_RUNNING) {
        Log("[+] RTCore64 服务已运行");
    } else {
        Log("[.] 启动 RTCore64 服务...");
        if (!StartServiceA(hSvc, 0, NULL)) {
            DWORD e = GetLastError();
            if (e != ERROR_SERVICE_ALREADY_RUNNING) {
                Log("[-] StartService 失败 (%lu)", e);
                CloseServiceHandle(hSvc); CloseServiceHandle(hSCM);
                return false;
            }
        }
        for (int i = 0; i < 30; i++) {
            Sleep(100);
            if (QueryServiceStatus(hSvc, &ss) && ss.dwCurrentState == SERVICE_RUNNING) break;
        }
        if (ss.dwCurrentState != SERVICE_RUNNING) {
            Log("[-] 服务未进入运行状态 (state=%lu)", ss.dwCurrentState);
            CloseServiceHandle(hSvc); CloseServiceHandle(hSCM);
            return false;
        }
        Log("[+] RTCore64 服务已启动");
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hSCM);
    return true;
}

static bool OpenRtCore(rtcore::RTCore& drv)
{
    try { drv.open(); return true; } catch (...) {}
    Log("[.] RTCore64 驱动未运行，检查/创建/启动服务...");
    if (EnsureRtCoreDriver()) {
        try { drv.open(); return true; } catch (...) {}
    }
    return false;
}

static void StopAndDeleteRtCore()
{
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCM) { Log("[.] StopAndDeleteRtCore: OpenSCManager 失败 (%lu)", GetLastError()); return; }
    SC_HANDLE hSvc = OpenServiceA(hSCM, "RTCore64", SERVICE_ALL_ACCESS);
    if (!hSvc) { CloseServiceHandle(hSCM); return; }

    SERVICE_STATUS ss = { 0 };
    if (QueryServiceStatus(hSvc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
        ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
        for (int i = 0; i < 50; i++) {
            Sleep(100);
            if (QueryServiceStatus(hSvc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) break;
        }
    }
    if (QueryServiceStatus(hSvc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) {
        if (DeleteService(hSvc)) Log("[+] RTCore64 服务已停止并删除");
        else Log("[.] RTCore64 服务已停止但删除失败 (%lu)", GetLastError());
    } else {
        Log("[.] RTCore64 服务未能停止（可能有其他进程占用设备），跳过删除");
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hSCM);
}

static bool SaveRawFile(const char* path, const BYTE* data, size_t len)
{
    FILE* f = fopen(path, "wb");
    if (!f) return false;
    size_t w = fwrite(data, 1, len, f);
    fclose(f);
    return w == len;
}

// ---------------- 重新签名可执行文件（生成 <exe>.sig） ----------------
static bool SignFile(const std::string& exePath, const std::vector<BYTE>& privBlob)
{
    std::ifstream ifs(exePath, std::ios::binary);
    if (!ifs) return false;
    std::vector<BYTE> content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    ifs.close();
    if (content.empty()) return false;

    std::vector<BYTE> digest = Sha256(content);
    std::vector<BYTE> sig = SignDigest(privBlob, digest); // 原始 R||S 64B

    std::string sigPath = exePath + ".sig";
    std::string bakPath = exePath + ".sig.bak";

    if (GetFileAttributesA(bakPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::ifstream isig(sigPath, std::ios::binary);
        if (isig.good()) {
            std::vector<BYTE> orig((std::istreambuf_iterator<char>(isig)), std::istreambuf_iterator<char>());
            isig.close();
            std::ofstream osig(bakPath, std::ios::binary);
            osig.write((const char*)orig.data(), (std::streamsize)orig.size());
        }
    }

    std::ofstream ofs(sigPath, std::ios::binary);
    ofs.write((const char*)sig.data(), (std::streamsize)sig.size());
    ofs.close();
    return true;
}

static int ResignExecutables(const std::string& dir, const std::vector<BYTE>& privBlob)
{
    static const char* kTargets[] = { "SandMan.exe", "SbieCtrl.exe", "SbieSvc.exe", "Start.exe" };
    int n = 0;
    for (auto* t : kTargets) {
        std::string exe = dir + "\\" + t;
        if (GetFileAttributesA(exe.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (SignFile(exe, privBlob)) {
            Log("[+]     已重签: %s.sig", t);
            n++;
        }
    }
    return n;
}

// 从 SbieDrv 服务路径推断安装目录，失败则用默认路径
static std::string GetInstallDir()
{
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCM) {
        SC_HANDLE hSvc = OpenServiceA(hSCM, "SbieDrv", SERVICE_QUERY_CONFIG);
        if (hSvc) {
            DWORD need = 0;
            QueryServiceConfigA(hSvc, NULL, 0, &need);
            std::vector<BYTE> buf(need > 0 ? need : 4096);
            LPQUERY_SERVICE_CONFIGA cfg = (LPQUERY_SERVICE_CONFIGA)buf.data();
            if (QueryServiceConfigA(hSvc, cfg, (DWORD)buf.size(), &need) && cfg->lpBinaryPathName) {
                std::string p = cfg->lpBinaryPathName;
                if (p.rfind("\\??\\", 0) == 0) p = p.substr(4);
                size_t slash = p.find_last_of("\\/");
                if (slash != std::string::npos) p = p.substr(0, slash);
                CloseServiceHandle(hSvc);
                CloseServiceHandle(hSCM);
                return p;
            }
            CloseServiceHandle(hSvc);
        }
        CloseServiceHandle(hSCM);
    }
    return "C:\\Program Files\\Sandboxie-Plus";
}

// ---------------- 一键流程 ----------------
// RAII：RunFlow 任何路径退出（包括提前 return）都停止并删除 RTCore64 服务。
// 需在 drv 之前声明，保证析构顺序为 drv（关句柄）→ guard（停服务）。
struct SvcGuard {
    bool active = false;
    ~SvcGuard() { if (active) StopAndDeleteRtCore(); }
};

void RunFlow(const std::string& name, const std::string& level, long long days)
{
    Log("[*] 一键流程: name=\"%s\" level=%s days=%lld", name.c_str(), level.c_str(), days);

    // 1) HWID
    std::string hwid = GetLocalUUID();
    if (hwid.empty()) { Log("[-] 读取本机 SMBIOS UUID 失败"); return; }
    Log("[+] 1/8 本机 HWID: %s", hwid.c_str());

    // 2) 密钥对
    std::vector<BYTE> priv, pub;
    try { GenerateKeyPair(priv, pub); }
    catch (const std::exception& e) { Log("[-] 2/8 密钥生成失败: %s", e.what()); return; }
    Log("[+] 2/8 已生成 ECDSA P-256 密钥对");

    // 3) 证书
    std::string certText = BuildCertificate(name, level, days, hwid, priv, true);
    { std::ofstream ofs("Certificate.dat", std::ios::binary); ofs << certText; }
    { std::ofstream ofs("key.hex");  ofs << Hex(priv) << "\n"; }
    { std::ofstream ofs("mypub.hex"); ofs << Hex(pub) << "\n"; }
    Log("[+] 3/8 已生成 Certificate.dat / key.hex / mypub.hex");
    Log("    公钥: %s", Hex(pub).c_str());

    // 4) 打开驱动（guard 在 drv 之前声明，确保退出时先关句柄再停服务）
    SvcGuard svcGuard;
    rtcore::RTCore drv;
    if (!OpenRtCore(drv)) {
        Log("[-] 4/8 无法打开 RTCore64 驱动，补丁跳过（证书已生成，可稍后手动补丁）");
        return;
    }
    svcGuard.active = true;
    Log("[+] 4/8 RTCore64 驱动已打开");

    // 5) 定位
    uint64_t baseVa = GetDriverBase("SbieDrv.sys");
    if (!baseVa) { Log("[-] 5/8 未找到 SbieDrv.sys，补丁跳过"); return; }
    Log("[+] 5/8 SbieDrv.sys 基址 VA: 0x%llX", (unsigned long long)baseVa);
    PeImageInfo img;
    if (!ReadPeImageInfo(drv, baseVa, img, true)) { Log("[-] 5/8 解析驱动 PE 头失败，补丁跳过"); return; }
    uint64_t keyVa = 0;
    PeSectionInfo keySec;
    if (!FindPublicKeyInImage(drv, baseVa, img, keyVa, keySec)) {
        Log("[-] 5/8 驱动映像中未找到 ECS1 公钥");
        return;
    }
    Log("[+]     公钥 VA=0x%llX", (unsigned long long)keyVa);

    // 6) 备份 + 写入 + 读回校验
    if (pub.size() != 72) { Log("[-] 6/8 导出的公钥长度异常 (%zu)", pub.size()); return; }
    BYTE orig[72] = { 0 };
    try { drv.read_va(keyVa, orig, 72); }
    catch (const std::exception& e) { Log("[-] 6/8 读取原公钥失败: %s", e.what()); return; }
    if (GetFileAttributesA("sbie_key_backup.bin") == INVALID_FILE_ATTRIBUTES) {
        if (SaveRawFile("sbie_key_backup.bin", orig, 72)) Log("[+] 6/8 原公钥已备份到 sbie_key_backup.bin");
        else Log("[-] 6/8 备份写入失败");
    } else {
        Log("[.] 6/8 备份文件已存在，跳过覆盖");
    }

    bool keyPatched = false;
    if (keySec.writable()) {
        // 旧版驱动公钥在可写的 .data 段，直接 4 字节写入
        Log("[.]     公钥位于可写段 %s，直接写入", keySec.name);
        try {
            for (size_t i = 0; i < 72; i += 4) {
                uint32_t v;
                memcpy(&v, pub.data() + i, 4);
                drv.write_u32(keyVa + i, v);
            }
            BYTE chk[72] = { 0 };
            drv.read_va(keyVa, chk, 72);
            if (memcmp(chk, pub.data(), 72) == 0) keyPatched = true;
            else {
                Log("[-] 6/8 读回校验失败，自动还原...");
                for (size_t i = 0; i < 72; i += 4) {
                    uint32_t v; memcpy(&v, orig + i, 4);
                    try { drv.write_u32(keyVa + i, v); } catch (...) {}
                }
            }
        } catch (const std::exception& e) {
            Log("[-] 6/8 写入失败: %s", e.what());
        }
    } else {
        // 1.18.7+ 驱动把 KphpTrustedPublicKey 改为 const，MSVC 将其放进只读的 .rdata。
        // 直接写会触发内核只读保护蓝屏，改为临时放开该页 PTE 的写保护。
        Log("[.]     公钥位于只读段 %s，通过 PTE 临时放开写保护后写入", keySec.name);
        keyPatched = WriteKeyToReadOnlySection(drv, keyVa, pub, orig);
    }
    if (!keyPatched) { Log("[-] 6/8 写入公钥失败，补丁未生效"); return; }
    Log("[+] 6/8 新公钥已写入并读回校验通过");

    // 7) 重签 exe
    std::string installDir = GetInstallDir();
    if (GetFileAttributesA(installDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Log("[-] 7/8 未找到安装目录 %s，跳过重签", installDir.c_str());
    } else {
        int n = ResignExecutables(installDir, priv);
        Log("[+] 7/8 已重签 %d 个可执行文件（原 .sig 备份为 *.sig.bak）", n);
    }

    // 8) 完成
    Log("");
    Log("[+] 8/8 全部完成！");
    Log("    证书: Certificate.dat（节点锁定 %s）", hwid.c_str());
    Log("    安装目录: %s", installDir.c_str());
    Log("    将 Certificate.dat 放入安装目录后重启 Sandboxie-Plus");
    Log("    注意: 内存补丁重启系统后失效；届时 *.sig.bak 需拷回还原");
}

// ---------------- 还原 ----------------
void RunRestore()
{
    Log("[*] 开始还原...");
    std::string installDir = GetInstallDir();
    static const char* kTargets[] = { "SandMan.exe", "SbieCtrl.exe", "SbieSvc.exe", "Start.exe" };
    for (auto* t : kTargets) {
        std::string bak = installDir + "\\" + t + ".sig.bak";
        std::string sig = installDir + "\\" + t + ".sig";
        if (GetFileAttributesA(bak.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        std::ifstream ib(bak, std::ios::binary);
        if (ib.good()) {
            std::vector<BYTE> data((std::istreambuf_iterator<char>(ib)), std::istreambuf_iterator<char>());
            ib.close();
            std::ofstream os(sig, std::ios::binary);
            os.write((const char*)data.data(), (std::streamsize)data.size());
            os.close();
            Log("[+] 已还原 %s.sig", t);
        }
    }
    std::string certIn = installDir + "\\Certificate.dat";
    if (GetFileAttributesA(certIn.c_str()) != INVALID_FILE_ATTRIBUTES) {
        DeleteFileA(certIn.c_str());
        Log("[+] 已移除安装目录的 Certificate.dat");
    }
    if (GetFileAttributesA("Certificate.dat") != INVALID_FILE_ATTRIBUTES) {
        DeleteFileA("Certificate.dat");
        Log("[+] 已移除当前目录的 Certificate.dat");
    }
    Log("[*] 还原完成。若驱动内存补丁仍在，请重启系统以彻底恢复原公钥。");
}

} // namespace sbu
