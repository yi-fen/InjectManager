#include "InjectManagerArchiveBridge.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <zlib.h>
#include "vendor/bzlib.h"
#include "vendor/lzma.h"
#include "vendor/libzstd.h"
typedef struct { uint8_t *p; size_t n, cap, limit; } im_outbuf;
static int im_append(im_outbuf *o, const uint8_t *p, size_t n) {
 if (n > o->limit - o->n) return -20;
 if (o->n+n > o->cap) { size_t c=o->cap?o->cap:65536; while(c<o->n+n){ if(c>o->limit/2){c=o->limit;break;} c*=2;} if(c<o->n+n)return -20; uint8_t*q=realloc(o->p,c);if(!q)return -21;o->p=q;o->cap=c; }
 memcpy(o->p+o->n,p,n);o->n+=n;return 0;
}
void im_decompress_free(void *p){free(p);}
int im_inflate_raw(const uint8_t *in,size_t in_n,size_t limit,uint8_t **out,size_t*out_n){
 if(!in||!out||!out_n||!limit)return -50;*out=NULL;*out_n=0;z_stream s;memset(&s,0,sizeof(s));if(inflateInit2(&s,-MAX_WBITS)!=Z_OK)return -51;
 im_outbuf o={0};o.limit=limit;s.next_in=(Bytef*)in;s.avail_in=(uInt)in_n;uint8_t chunk[65536];int z=Z_OK,rc=0;
 while(z==Z_OK){s.next_out=chunk;s.avail_out=sizeof(chunk);z=inflate(&s,Z_NO_FLUSH);size_t made=sizeof(chunk)-s.avail_out;if(made&&(rc=im_append(&o,chunk,made)))break;if(z!=Z_OK&&z!=Z_STREAM_END){rc=-52;break;}if(z==Z_OK&&s.avail_in==0&&s.avail_out!=0){rc=-52;break;}}
 if(!rc&&(z!=Z_STREAM_END||s.avail_in!=0))rc=-52;inflateEnd(&s);if(rc){free(o.p);return rc;}*out=o.p;*out_n=o.n;return 0;
}
uint32_t im_crc32(const uint8_t*in,size_t n){uLong v=crc32(0L,Z_NULL,0);if(in&&n)v=crc32(v,in,(uInt)n);return(uint32_t)v;}
int im_read_regular_file_nofollow(const char*path,size_t max,uint8_t**out,size_t*out_n){
 if(!path||!out||!out_n||!max)return -60;*out=NULL;*out_n=0;int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return -61;struct stat a,b;
 if(fstat(fd,&a)<0||!S_ISREG(a.st_mode)||a.st_nlink!=1||a.st_size<0||(uint64_t)a.st_size>max){close(fd);return -62;}size_t n=(size_t)a.st_size;uint8_t*p=malloc(n?n:1);if(!p){close(fd);return -63;}size_t off=0;
 while(off<n){ssize_t r=read(fd,p+off,n-off);if(r<0&&errno==EINTR)continue;if(r<=0){free(p);close(fd);return -64;}off+=(size_t)r;}uint8_t extra;ssize_t x;do{x=read(fd,&extra,1);}while(x<0&&errno==EINTR);int ok=fstat(fd,&b)==0;close(fd);
 if(x!=0||!ok||a.st_size!=b.st_size||a.st_mtime!=b.st_mtime||a.st_ino!=b.st_ino||a.st_dev!=b.st_dev){free(p);return -65;}*out=p;*out_n=n;return 0;
}
int im_safe_write_entry(const char*root,const char*rel,const uint8_t*data,size_t n,unsigned int mode,int is_dir){
 if(!root||!rel||!rel[0]||rel[0]=='/')return -30;int d=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(d<0)return -31;char*copy=strdup(rel);if(!copy){close(d);return -32;}char*save=NULL;char*part=strtok_r(copy,"/",&save);if(!part){free(copy);close(d);return -33;}int rc=0;
 while(part){if(!strcmp(part,".")||!strcmp(part,"..")||strchr(part,'\\')){rc=-34;break;}char*next=strtok_r(NULL,"/",&save);if(next){if(mkdirat(d,part,0755)<0&&errno!=EEXIST){rc=-35;break;}int child=openat(d,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(child<0){rc=-36;break;}close(d);d=child;}else if(is_dir){if(mkdirat(d,part,0755)<0&&errno!=EEXIST){rc=-37;break;}int child=openat(d,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(child<0){rc=-38;break;}close(child);}else{int fd=openat(d,part,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,(mode&0777)&~06000);if(fd<0){rc=-39;break;}size_t off=0;while(off<n){ssize_t w=write(fd,data+off,n-off);if(w<0&&errno==EINTR)continue;if(w<=0){rc=-40;break;}off+=(size_t)w;}if(close(fd)<0&&!rc)rc=-41;if(rc)unlinkat(d,part,0);}part=next;}
 free(copy);close(d);return rc;
}

#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <limits.h>

/* Bounded DEB decompression: 0=identity, 1=gzip, 2=xz, 3=zstd, 4=bzip2, 5=lzma-alone.
 * The decoder requires a single complete stream and rejects trailing bytes. */
typedef struct { uint8_t *p; size_t n, cap, limit; } im_deb_outbuf;
static int im_deb_append(im_deb_outbuf *o, const uint8_t *p, size_t n) {
    if (n > o->limit - o->n) return -20;
    if (o->n + n > o->cap) {
        size_t c = o->cap ? o->cap : 65536;
        while (c < o->n + n) { if (c > o->limit / 2) { c = o->limit; break; } c *= 2; }
        if (c < o->n + n) return -20;
        uint8_t *q = (uint8_t *)realloc(o->p, c); if (!q) return -21;
        o->p = q; o->cap = c;
    }
    memcpy(o->p + o->n, p, n); o->n += n; return 0;
}
int im_deb_decompress(const uint8_t *in, size_t in_n, int fmt, size_t limit, uint8_t **out, size_t *out_n) {
    if (!in || !in_n || !out || !out_n || !limit) return -1;
    *out = NULL; *out_n = 0; im_deb_outbuf o = {0}; o.limit = limit;
    uint8_t chunk[65536]; int rc = 0;
    if (fmt == 0) rc = im_deb_append(&o, in, in_n);
    else if (fmt == 1) {
        z_stream z; memset(&z, 0, sizeof(z));
        if (inflateInit2(&z, MAX_WBITS + 32) != Z_OK) rc = -2;
        else { z.next_in=(Bytef *)in; z.avail_in=(uInt)in_n; int st=Z_OK;
            do { z.next_out=chunk; z.avail_out=sizeof(chunk); st=inflate(&z,Z_NO_FLUSH);
                size_t made=sizeof(chunk)-z.avail_out; if(made&&(rc=im_deb_append(&o,chunk,made))) break;
                if(st!=Z_OK&&st!=Z_STREAM_END){rc=-3;break;}
            } while(st!=Z_STREAM_END);
            if(!rc&&(st!=Z_STREAM_END||z.avail_in!=0))rc=-3; inflateEnd(&z);
        }
    } else if (fmt == 2 || fmt == 5) {
        lzma_stream z=LZMA_STREAM_INIT;
        lzma_ret st = fmt==2 ? lzma_stream_decoder(&z,128ULL*1024ULL*1024ULL,0) : lzma_alone_decoder(&z,128ULL*1024ULL*1024ULL);
        if(st!=LZMA_OK) rc=-4;
        else { z.next_in=in; z.avail_in=in_n;
            do { z.next_out=chunk; z.avail_out=sizeof(chunk); st=lzma_code(&z,LZMA_FINISH);
                size_t made=sizeof(chunk)-z.avail_out; if(made&&(rc=im_deb_append(&o,chunk,made)))break;
                if(st!=LZMA_OK&&st!=LZMA_STREAM_END){rc=-5;break;}
            } while(st!=LZMA_STREAM_END);
            if(!rc&&(st!=LZMA_STREAM_END||z.avail_in!=0))rc=-5; lzma_end(&z);
        }
    } else if (fmt == 3) {
        ZSTD_DStream *z=ZSTD_createDStream(); if(!z)rc=-6;
        else { size_t q=ZSTD_DCtx_setParameter(z,ZSTD_d_windowLogMax,27); if(ZSTD_isError(q))rc=-6;
            if(!rc){q=ZSTD_initDStream(z);if(ZSTD_isError(q))rc=-6;}
            ZSTD_inBuffer ib={in,in_n,0}; size_t last=1;
            while(!rc&&ib.pos<ib.size){ZSTD_outBuffer ob={chunk,sizeof(chunk),0};last=ZSTD_decompressStream(z,&ob,&ib);
                if(ZSTD_isError(last)){rc=-7;break;} if(ob.pos&&(rc=im_deb_append(&o,chunk,ob.pos)))break;}
            if(!rc&&(last!=0||ib.pos!=ib.size))rc=-7; ZSTD_freeDStream(z);
        }
    } else if (fmt == 4) {
        bz_stream z; memset(&z,0,sizeof(z)); if(BZ2_bzDecompressInit(&z,0,0)!=BZ_OK)rc=-8;
        else { z.next_in=(char *)in; z.avail_in=(unsigned int)in_n; int st=BZ_OK;
            do {z.next_out=(char *)chunk;z.avail_out=sizeof(chunk);st=BZ2_bzDecompress(&z);
                size_t made=sizeof(chunk)-z.avail_out;if(made&&(rc=im_deb_append(&o,chunk,made)))break;
                if(st!=BZ_OK&&st!=BZ_STREAM_END){rc=-9;break;}
            }while(st!=BZ_STREAM_END);
            if(!rc&&(st!=BZ_STREAM_END||z.avail_in!=0))rc=-9;BZ2_bzDecompressEnd(&z);
        }
    } else rc=-10;
    if(rc){free(o.p);return rc;} *out=o.p;*out_n=o.n;return 0;
}


/* Descriptor-based intake copy. Source is opened once, never followed through a final
 * symlink, and (for directory members) every parent component is resolved with
 * openat(O_DIRECTORY|O_NOFOLLOW). The copied byte count must match the opened
 * inode's stable metadata; destination creation is exclusive and durable. */
static int im_stat_stable(const struct stat *a, const struct stat *b) {
#if defined(__APPLE__)
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
           a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}
static int im_copy_fd_to_path(int source_fd, const char *destination, size_t maximum) {
    enum { copy_chunk_size = 128 * 1024 };
    struct stat before, after;
    if (fstat(source_fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size < 0 ||
        (uint64_t)before.st_size > (uint64_t)maximum) return -70;

    /* This runs on Swift concurrency worker threads with a small stack. Do not
     * place a large copy buffer in this function's stack frame. */
    uint8_t *buffer = (uint8_t *)malloc(copy_chunk_size);
    if (!buffer) return -90;

    int out = open(destination, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600);
    if (out < 0) {
        free(buffer);
        return -71;
    }

    int rc = 0;
    uint64_t copied = 0;
    while (copied < (uint64_t)before.st_size) {
        uint64_t remaining = (uint64_t)before.st_size - copied;
        size_t want = remaining > copy_chunk_size ? copy_chunk_size : (size_t)remaining;
        ssize_t n = read(source_fd, buffer, want);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { rc = -72; break; }
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(out, buffer + off, (size_t)n - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { rc = -73; break; }
            off += (size_t)w;
        }
        if (rc) break;
        copied += (uint64_t)n;
    }
    uint8_t extra; ssize_t tail = -1;
    if (!rc) { do { tail = read(source_fd, &extra, 1); } while (tail < 0 && errno == EINTR); if (tail != 0) rc = -74; }
    if (!rc && (fstat(source_fd, &after) != 0 || !im_stat_stable(&before, &after))) rc = -75;
    if (!rc && fsync(out) != 0) rc = -76;
    if (close(out) != 0 && !rc) rc = -77;
    if (rc) unlink(destination);
    free(buffer);
    return rc;
}
int im_copy_regular_file_nofollow(const char *source, const char *destination, size_t maximum) {
    if (!source || !destination || !maximum) return -78;
    int fd = open(source, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return -79;
    int rc = im_copy_fd_to_path(fd, destination, maximum);
    close(fd); return rc;
}
int im_open_directory_nofollow(const char *path) {
    if (!path || !path[0]) return -88;
    int fd = open(path, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    return fd < 0 ? -89 : fd;
}
void im_close_descriptor(int fd) { if (fd >= 0) close(fd); }
static int im_open_at_regular(int root_fd, const char *relative) {
    if (root_fd < 0 || !relative || !relative[0] || relative[0] == '/' || strchr(relative, '\\')) return -80;
    int dir = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (dir < 0) return -81;
    char *copy = strdup(relative); if (!copy) { close(dir); return -82; }
    char *save = NULL; char *part = strtok_r(copy, "/", &save); int result = -1;
    if (!part) { free(copy); close(dir); return -83; }
    while (part) {
        if (!strcmp(part, ".") || !strcmp(part, "..") || !part[0]) { result = -84; break; }
        char *next = strtok_r(NULL, "/", &save);
        if (next) {
            int child = openat(dir, part, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if (child < 0) { result = -85; break; }
            close(dir); dir = child;
        } else {
            result = openat(dir, part, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        }
        part = next;
    }
    free(copy); close(dir);
    if (result < 0) return result;
    struct stat st;
    if (fstat(result, &st) != 0 || !S_ISREG(st.st_mode)) { close(result); return -86; }
    return result;
}
int im_copy_regular_file_at(int root_fd, const char *relative, const char *destination, size_t maximum) {
    if (!destination || !maximum) return -87;
    int fd = im_open_at_regular(root_fd, relative);
    if (fd < 0) return fd;
    int rc = im_copy_fd_to_path(fd, destination, maximum);
    close(fd); return rc;
}
int im_copy_regular_file_beneath(const char *source_root, const char *relative, const char *destination, size_t maximum) {
    if (!destination || !maximum) return -87;
    int root_fd = im_open_directory_nofollow(source_root);
    if (root_fd < 0) return root_fd;
    int rc = im_copy_regular_file_at(root_fd, relative, destination, maximum);
    close(root_fd); return rc;
}

int fk_decompress(const uint8_t *input, size_t input_size, int format,
                  size_t output_limit, uint8_t **output, size_t *output_size) {
    if (!input || !input_size || input_size > UINT_MAX || !output || !output_size || !output_limit || format != 1) return -1;
    *output = NULL; *output_size = 0;
    z_stream stream; memset(&stream, 0, sizeof(stream));
    if (inflateInit2(&stream, MAX_WBITS + 32) != Z_OK) return -2;
    stream.next_in = (Bytef *)input;
    stream.avail_in = (uInt)input_size;
    size_t capacity = output_limit < 65536 ? output_limit : 65536;
    uint8_t *buffer = (uint8_t *)malloc(capacity ? capacity : 1);
    if (!buffer) { inflateEnd(&stream); return -3; }
    int status = Z_OK; size_t used = 0;
    while (status == Z_OK) {
        if (used == capacity) {
            if (capacity >= output_limit) { status = Z_MEM_ERROR; break; }
            size_t next = capacity > output_limit / 2 ? output_limit : capacity * 2;
            uint8_t *grown = (uint8_t *)realloc(buffer, next);
            if (!grown) { status = Z_MEM_ERROR; break; }
            buffer = grown; capacity = next;
        }
        stream.next_out = buffer + used;
        stream.avail_out = (uInt)((capacity - used) > UINT_MAX ? UINT_MAX : capacity - used);
        uInt before = stream.avail_out;
        status = inflate(&stream, Z_NO_FLUSH);
        used += (size_t)(before - stream.avail_out);
        if (status != Z_OK && status != Z_STREAM_END) break;
    }
    int valid = status == Z_STREAM_END && stream.avail_in == 0;
    inflateEnd(&stream);
    if (!valid) { free(buffer); return -4; }
    *output = buffer; *output_size = used; return 0;
}
void fk_decompress_free(void *buffer) { free(buffer); }

#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
int im_verify_openpgp_signature_fingerprint(const char *gpgv_path, const char *keyring_path,
                                const char *homedir_path, const char *signature_path,
                                const char *signed_path, char *fingerprint, size_t fingerprint_capacity) {
    if (!gpgv_path || !keyring_path || !homedir_path || !signature_path || !fingerprint ||
        fingerprint_capacity < 41 || gpgv_path[0] != '/' || keyring_path[0] != '/' ||
        homedir_path[0] != '/' || signature_path[0] != '/' || (signed_path && signed_path[0] != '/')) return -100;
    fingerprint[0] = '\0';
    int pipefd[2];
    if (pipe(pipefd) != 0) return -101;
    pid_t pid = -1;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) { close(pipefd[0]); close(pipefd[1]); return -102; }
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    char *argv_inline[] = {(char *)gpgv_path, (char *)"--status-fd", (char *)"1", (char *)"--homedir", (char *)homedir_path,
        (char *)"--keyring", (char *)keyring_path, (char *)signature_path, NULL};
    char *argv_detached[] = {(char *)gpgv_path, (char *)"--status-fd", (char *)"1", (char *)"--homedir", (char *)homedir_path,
        (char *)"--keyring", (char *)keyring_path, (char *)signature_path, (char *)signed_path, NULL};
    int rc = posix_spawn(&pid, gpgv_path, &actions, NULL, signed_path ? argv_detached : argv_inline, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (rc != 0) { close(pipefd[0]); return -103; }
    char status_output[16384]; size_t used = 0; char discard[4096];
    for (;;) {
        char *target = used < sizeof(status_output) - 1 ? status_output + used : discard;
        size_t capacity = used < sizeof(status_output) - 1 ? sizeof(status_output) - 1 - used : sizeof(discard);
        ssize_t n = read(pipefd[0], target, capacity);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(pipefd[0]); return -104; }
        if (n == 0) break;
        if (target != discard) used += (size_t)n;
    }
    close(pipefd[0]); status_output[used] = '\0';
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) { if (errno != EINTR) return -105; }
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) return -106;
    const char *marker = "[GNUPG:] VALIDSIG ";
    char *line = strstr(status_output, marker);
    if (!line) return -107;
    line += strlen(marker);
    char signer[129] = {0}, primary[129] = {0};
    size_t n = 0;
    while (line[n] && line[n] != ' ' && line[n] != '\r' && line[n] != '\n' && n < sizeof(signer)-1) { signer[n] = line[n]; n++; }
    if (n < 40 || n > 64) return -108;
    char *last = strrchr(line, ' ');
    if (last && last[1]) {
        size_t pn = 0; last++;
        while (last[pn] && last[pn] != '\r' && last[pn] != '\n' && pn < sizeof(primary)-1) { primary[pn] = last[pn]; pn++; }
        if (pn < 40 || pn > 64) primary[0] = '\0';
    }
    const char *selected = primary[0] ? primary : signer;
    for (const char *c = selected; *c; c++) if (!((*c >= '0' && *c <= '9') || (*c >= 'A' && *c <= 'F') || (*c >= 'a' && *c <= 'f'))) return -109;
    if (strlen(selected) + 1 > fingerprint_capacity) return -110;
    strcpy(fingerprint, selected);
    return 0;
}
int im_verify_openpgp_signature(const char *gpgv_path, const char *keyring_path,
                                const char *homedir_path, const char *signature_path,
                                const char *signed_path) {
    char fingerprint[129];
    return im_verify_openpgp_signature_fingerprint(gpgv_path, keyring_path, homedir_path,
        signature_path, signed_path, fingerprint, sizeof(fingerprint));
}
