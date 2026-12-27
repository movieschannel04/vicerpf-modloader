#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <cassert>
#include <algorithm>
#include <cstdio>
struct Header { uint64_t offset=0, stock=0; uint32_t length=0; }; struct Patch { Header head; std::vector<uint8_t> bytes; };
uint64_t fnv1a(const void* data, size_t n, uint64_t h = 0xCBF29CE484222325ull) {
    auto b = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 0x100000001B3ull;
    return h;
}

constexpr uint64_t kR885Offset = 0x1B83010ull;
constexpr uint64_t kR885Length = 0x4586ull;
bool r885FullyInView(uint64_t offset, uint64_t size, uint64_t start, uint64_t length) {
    return length && start >= offset && start - offset <= size && length <= size - (start - offset);
}
#ifdef _MSC_VER
// Separate leaf routine: do not put C++ objects requiring unwinding inside SEH.
bool r885Copy(void* dst, const void* src, size_t length) {
    __try { memcpy(dst, src, length); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
#else
// Fail closed on toolchains without the guarded copy implementation.
bool r885Copy(void*, const void*, size_t) { return false; }
#endif

enum class R885Result { Unsupported, Fingerprint, Protection, Applied, CopyFailed, RestoreFailed };
R885Result r885Apply(void* base, uint64_t off, uint64_t size, const Patch& p) {
    if (!base || !r885FullyInView(off, size, p.head.offset, p.head.length) ||
        p.head.length != kR885Length || p.head.offset != kR885Offset ||
        p.bytes.size() != p.head.length) return R885Result::Unsupported;
    const uintptr_t address = reinterpret_cast<uintptr_t>(base);
    const uint64_t delta = p.head.offset - off;
    if (delta > UINTPTR_MAX - address || p.head.length > UINTPTR_MAX - address - delta)
        return R885Result::Unsupported;
    auto* at = reinterpret_cast<uint8_t*>(address + static_cast<uintptr_t>(delta));
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(at, &mbi, sizeof mbi) ||
        mbi.AllocationBase != base || mbi.State != MEM_COMMIT || mbi.Type != MEM_MAPPED ||
        mbi.Protect != PAGE_READONLY || reinterpret_cast<uintptr_t>(mbi.BaseAddress) > reinterpret_cast<uintptr_t>(at) ||
        !r885FullyInView(reinterpret_cast<uintptr_t>(mbi.BaseAddress), mbi.RegionSize,
                         reinterpret_cast<uintptr_t>(at), p.head.length))
        return R885Result::Unsupported;
    // Fixed-size stack buffer: no allocations or exceptions in the mapping hook.
    uint8_t stock[kR885Length];
    if (!r885Copy(stock, at, p.head.length) || fnv1a(stock, p.head.length) != p.head.stock)
        return R885Result::Fingerprint;
    DWORD old = 0;
    // Never PAGE_READWRITE: only private COW pages, never writable file-backed pages.
    if (!VirtualProtect(at, p.head.length, PAGE_WRITECOPY, &old))
        return R885Result::Protection;
    DWORD discard = 0;
    if (old != PAGE_READONLY) {
        return VirtualProtect(at, p.head.length, old, &discard) ?
            R885Result::Unsupported : R885Result::RestoreFailed;
    }
    const bool copied = r885Copy(at, p.bytes.data(), p.head.length);
    const bool recovered = copied || r885Copy(at, stock, p.head.length);
    const bool restored = VirtualProtect(at, p.head.length, old, &discard) != FALSE;
    if (!restored || !recovered) return R885Result::RestoreFailed;
    return copied ? R885Result::Applied : R885Result::CopyFailed;
}


int main() {
 wchar_t directory[MAX_PATH]{}, path[MAX_PATH]{};
 if(!GetTempPathW(MAX_PATH,directory)||!GetTempFileNameW(directory,L"r85",0,path))return 1;
 HANDLE f=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_TEMPORARY,nullptr);
 if(f==INVALID_HANDLE_VALUE){DeleteFileW(path);return 2;}
 std::vector<uint8_t> stock(0x10000,0x11);DWORD wrote=0;
 bool ok=WriteFile(f,stock.data(),static_cast<DWORD>(stock.size()),&wrote,nullptr)&&wrote==stock.size();
 CloseHandle(f);
 f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
 HANDLE m=f==INVALID_HANDLE_VALUE?nullptr:CreateFileMappingW(f,nullptr,PAGE_WRITECOPY,0,0,nullptr);
 void* view=m?MapViewOfFile(m,FILE_MAP_READ,0,0,stock.size()):nullptr;
 const uint64_t off=0x1B80000; const size_t delta=kR885Offset-off;
 Patch p; p.head.offset=kR885Offset;p.head.length=static_cast<uint32_t>(kR885Length);
 p.bytes.assign(kR885Length,0x22);p.head.stock=fnv1a(stock.data()+delta,kR885Length);
 auto result=ok&&view?r885Apply(view,off,stock.size(),p):R885Result::Unsupported;
 std::vector<uint8_t> actual(stock.size());DWORD got=0;
 LARGE_INTEGER zero{};ok=ok&&f!=INVALID_HANDLE_VALUE&&SetFilePointerEx(f,zero,nullptr,FILE_BEGIN)&&ReadFile(f,actual.data(),static_cast<DWORD>(actual.size()),&got,nullptr)&&got==actual.size()&&actual==stock;
 if(result==R885Result::Applied) {
   auto* b=static_cast<uint8_t*>(view);
   for(size_t i=0;i<stock.size();i++)ok=ok&&b[i]==(i>=delta&&i<delta+kR885Length?0x22:0x11);
 }
 if(view)UnmapViewOfFile(view);if(m)CloseHandle(m);if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);DeleteFileW(path);
 printf("Original unchanged=%d, COW result=%d (3 is APPLIED; 2 is protection HOLD)\n",ok?1:0,static_cast<int>(result));
 return ok&&result==R885Result::Applied?0:3;
}
