/*
 * forensics_media.c -- the video engine of `forensics-media-helper`.
 *
 * A thin wrapper over FFmpeg (LGPL, decoding only) with a small, stable C API
 * (`fm_*`) that the helper loads at run time. FFmpeg reads **only through the
 * two callbacks the caller gives** (`fm_read_fn`, `fm_seek_fn`): it opens no
 * file and no URL, so the helper can run in a sandbox that allows neither.
 * Everything here treats the file as hostile: the sizes it reports are
 * checked, the work done for one answer is bounded (packets, frames, pixels),
 * and every failure is a message, never an abort.
 *
 * Built into one shared library by `scripts/media/build-ffmpeg-unix.sh`.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>
#include <libswscale/swscale.h>
#include <libavutil/avutil.h>
#include <libavutil/dict.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libavutil/mathematics.h>
#include <libavutil/pixdesc.h>
#include <libavutil/samplefmt.h>
#include <libavutil/channel_layout.h>

#define FM_API_VERSION 2

#if defined(_WIN32)
#define FM_EXPORT __declspec(dllexport)
#else
#define FM_EXPORT __attribute__((visibility("default")))
#endif

/* A picture bigger than this (a side, or all its pixels) is refused. */
#define FM_MAX_SIDE 16384
#define FM_MAX_PIXELS (120LL * 1000 * 1000)
/* What is read to find the streams, and the work done to reach one picture. */
#define FM_PROBE_BYTES (8 * 1024 * 1024)
#define FM_ANALYZE_US (5 * 1000 * 1000)
#define FM_MAX_PACKETS 4000
#define FM_MAX_FRAMES 600
#define FM_IO_BUFFER (64 * 1024)
#define FM_MAX_STREAMS 64

typedef int (*fm_read_fn)(void *user, uint8_t *buf, int size);
typedef int64_t (*fm_seek_fn)(void *user, int64_t offset, int whence);

typedef struct fm_stream {
    int kind; /* 0 video, 1 audio, 2 subtitle, 3 other */
    char codec[48];
    int width, height;
    int fps_num, fps_den;
    int sample_rate, channels;
    int64_t bit_rate;
    int64_t duration_us; /* -1 unknown */
    int attached_picture;
} fm_stream_info;

typedef struct fm_media {
    AVFormatContext *fc;
    AVIOContext *io;
    fm_read_fn read;
    fm_seek_fn seek;
    void *user;
    int64_t size;
} fm_media;

static void say(char *err, int errlen, const char *what, int code) {
    if (!err || errlen <= 0) return;
    char detail[96] = "";
    if (code < 0) av_strerror(code, detail, sizeof detail);
    snprintf(err, (size_t)errlen, "%s%s%s", what, code < 0 ? ": " : "", detail);
}

static int io_read(void *opaque, uint8_t *buf, int size) {
    fm_media *m = opaque;
    int n = m->read(m->user, buf, size);
    if (n == 0) return AVERROR_EOF;
    if (n < 0) return AVERROR(EIO);
    return n;
}

static int64_t io_seek(void *opaque, int64_t offset, int whence) {
    fm_media *m = opaque;
    if (whence & AVSEEK_SIZE) return m->size;
    return m->seek(m->user, offset, whence & ~AVSEEK_FORCE);
}

FM_EXPORT int fm_api_version(void) { return FM_API_VERSION; }

FM_EXPORT const char *fm_ffmpeg_version(void) { return av_version_info(); }

FM_EXPORT void fm_free(void *p) { free(p); }

FM_EXPORT void fm_close(fm_media *m) {
    if (!m) return;
    if (m->fc) avformat_close_input(&m->fc);
    if (m->io) {
        av_freep(&m->io->buffer);
        avio_context_free(&m->io);
    }
    free(m);
}

FM_EXPORT fm_media *fm_open(void *user, fm_read_fn read, fm_seek_fn seek, int64_t size, char *err,
                  int errlen) {
    av_log_set_level(AV_LOG_QUIET);
    if (size <= 0) {
        say(err, errlen, "empty file", 0);
        return NULL;
    }
    fm_media *m = calloc(1, sizeof *m);
    if (!m) {
        say(err, errlen, "out of memory", 0);
        return NULL;
    }
    m->read = read;
    m->seek = seek;
    m->user = user;
    m->size = size;
    uint8_t *buffer = av_malloc(FM_IO_BUFFER);
    m->io = buffer ? avio_alloc_context(buffer, FM_IO_BUFFER, 0, m, io_read, NULL, io_seek) : NULL;
    m->fc = avformat_alloc_context();
    if (!m->io || !m->fc) {
        if (!m->io) av_free(buffer);
        say(err, errlen, "out of memory", 0);
        fm_close(m);
        return NULL;
    }
    m->fc->pb = m->io;
    m->fc->flags |= AVFMT_FLAG_CUSTOM_IO;
    m->fc->max_streams = FM_MAX_STREAMS;
    AVDictionary *opts = NULL;
    av_dict_set_int(&opts, "probesize", FM_PROBE_BYTES, 0);
    av_dict_set_int(&opts, "analyzeduration", FM_ANALYZE_US, 0);
    int r = avformat_open_input(&m->fc, NULL, NULL, &opts);
    av_dict_free(&opts);
    if (r < 0) {
        /* avformat_open_input frees the context itself on failure. */
        m->fc = NULL;
        say(err, errlen, "not a recording FFmpeg reads", r);
        fm_close(m);
        return NULL;
    }
    r = avformat_find_stream_info(m->fc, NULL);
    if (r < 0) {
        say(err, errlen, "streams not found", r);
        fm_close(m);
        return NULL;
    }
    return m;
}

FM_EXPORT const char *fm_format(fm_media *m) {
    return (m && m->fc && m->fc->iformat) ? m->fc->iformat->long_name : "";
}

FM_EXPORT int64_t fm_duration_us(fm_media *m) {
    return (m && m->fc && m->fc->duration > 0) ? m->fc->duration : -1;
}

FM_EXPORT int64_t fm_bit_rate(fm_media *m) { return (m && m->fc) ? m->fc->bit_rate : 0; }

FM_EXPORT int fm_stream_count(fm_media *m) { return (m && m->fc) ? (int)m->fc->nb_streams : 0; }

FM_EXPORT int fm_stream_get(fm_media *m, int i, fm_stream_info *out) {
    if (!m || !m->fc || i < 0 || (unsigned)i >= m->fc->nb_streams || !out) return -1;
    AVStream *st = m->fc->streams[i];
    AVCodecParameters *p = st->codecpar;
    memset(out, 0, sizeof *out);
    switch (p->codec_type) {
    case AVMEDIA_TYPE_VIDEO: out->kind = 0; break;
    case AVMEDIA_TYPE_AUDIO: out->kind = 1; break;
    case AVMEDIA_TYPE_SUBTITLE: out->kind = 2; break;
    default: out->kind = 3; break;
    }
    snprintf(out->codec, sizeof out->codec, "%s", avcodec_get_name(p->codec_id));
    out->width = p->width;
    out->height = p->height;
    AVRational fr = st->avg_frame_rate.num ? st->avg_frame_rate : st->r_frame_rate;
    out->fps_num = fr.num;
    out->fps_den = fr.den;
    out->sample_rate = p->sample_rate;
    out->channels = p->ch_layout.nb_channels;
    out->bit_rate = p->bit_rate;
    out->duration_us = st->duration > 0 && st->time_base.den > 0
                           ? av_rescale_q(st->duration, st->time_base, AV_TIME_BASE_Q)
                           : -1;
    out->attached_picture = (st->disposition & AV_DISPOSITION_ATTACHED_PIC) != 0;
    return 0;
}

/* The i-th tag of the container (title, creation_time, encoder, location...),
 * or of stream `stream` when it is >= 0. 0 when there is one, -1 past the end. */
FM_EXPORT int fm_tag(fm_media *m, int stream, int i, char *key, int keylen, char *val, int vallen) {
    if (!m || !m->fc || i < 0) return -1;
    AVDictionary *d = m->fc->metadata;
    if (stream >= 0) {
        if ((unsigned)stream >= m->fc->nb_streams) return -1;
        d = m->fc->streams[stream]->metadata;
    }
    const AVDictionaryEntry *e = NULL;
    for (int n = 0; n <= i; n++) {
        e = av_dict_iterate(d, e);
        if (!e) return -1;
    }
    snprintf(key, (size_t)keylen, "%s", e->key);
    snprintf(val, (size_t)vallen, "%s", e->value);
    return 0;
}

/* The picture of `frame` as RGB24, its longer side at most `max_side`. */
static uint8_t *to_rgb(const AVFrame *frame, int max_side, int *w, int *h, char *err, int errlen) {
    int sw = frame->width, sh = frame->height;
    if (sw <= 0 || sh <= 0 || sw > FM_MAX_SIDE || sh > FM_MAX_SIDE ||
        (int64_t)sw * sh > FM_MAX_PIXELS) {
        say(err, errlen, "picture size out of range", 0);
        return NULL;
    }
    /* Square pixels: the display width is the coded width times the aspect. */
    double dw = sw;
    if (frame->sample_aspect_ratio.num > 0 && frame->sample_aspect_ratio.den > 0)
        dw = sw * (double)frame->sample_aspect_ratio.num / frame->sample_aspect_ratio.den;
    double scale = 1.0;
    double longer = dw > sh ? dw : sh;
    if (max_side > 0 && longer > max_side) scale = max_side / longer;
    int ow = (int)(dw * scale + 0.5), oh = (int)(sh * scale + 0.5);
    if (ow < 1) ow = 1;
    if (oh < 1) oh = 1;
    struct SwsContext *sws = sws_getContext(sw, sh, (enum AVPixelFormat)frame->format, ow, oh,
                                            AV_PIX_FMT_RGB24, SWS_BILINEAR, NULL, NULL, NULL);
    if (!sws) {
        say(err, errlen, "pixel format not converted", 0);
        return NULL;
    }
    uint8_t *rgb = malloc((size_t)ow * (size_t)oh * 3);
    if (!rgb) {
        sws_freeContext(sws);
        say(err, errlen, "out of memory", 0);
        return NULL;
    }
    uint8_t *dst[4] = {rgb, NULL, NULL, NULL};
    int dst_stride[4] = {ow * 3, 0, 0, 0};
    sws_scale(sws, (const uint8_t *const *)frame->data, frame->linesize, 0, sh, dst, dst_stride);
    sws_freeContext(sws);
    *w = ow;
    *h = oh;
    return rgb;
}

/* A picture of the best video stream at `time_us` (the first one at or after
 * it, found from the keyframe before), RGB24, longer side <= max_side.
 * malloc'd: free it with fm_free. NULL with `err` set when there is none. */
FM_EXPORT uint8_t *fm_frame(fm_media *m, int64_t time_us, int max_side, int *w, int *h, char *err,
                  int errlen) {
    if (!m || !m->fc) {
        say(err, errlen, "not open", 0);
        return NULL;
    }
    const AVCodec *codec = NULL;
    int idx = av_find_best_stream(m->fc, AVMEDIA_TYPE_VIDEO, -1, -1, &codec, 0);
    if (idx < 0 || !codec) {
        say(err, errlen, "no picture stream", 0);
        return NULL;
    }
    AVStream *st = m->fc->streams[idx];
    AVCodecContext *cc = avcodec_alloc_context3(codec);
    AVFrame *frame = av_frame_alloc();
    AVPacket *pkt = av_packet_alloc();
    uint8_t *result = NULL;
    if (!cc || !frame || !pkt) {
        say(err, errlen, "out of memory", 0);
        goto done;
    }
    int r = avcodec_parameters_to_context(cc, st->codecpar);
    if (r < 0) {
        say(err, errlen, "codec parameters", r);
        goto done;
    }
    cc->thread_count = 1;
    r = avcodec_open2(cc, codec, NULL);
    if (r < 0) {
        say(err, errlen, "decoder not opened", r);
        goto done;
    }
    /* A cover picture carried in the tags is one packet. */
    if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) {
        av_packet_ref(pkt, &st->attached_pic);
        if (avcodec_send_packet(cc, pkt) >= 0 && avcodec_receive_frame(cc, frame) >= 0)
            result = to_rgb(frame, max_side, w, h, err, errlen);
        else
            say(err, errlen, "cover not decoded", 0);
        goto done;
    }
    int64_t target = 0;
    int have_target = time_us > 0;
    if (have_target) {
        target = av_rescale_q(time_us, AV_TIME_BASE_Q, st->time_base);
        if (st->start_time != AV_NOPTS_VALUE) target += st->start_time;
        if (av_seek_frame(m->fc, idx, target, AVSEEK_FLAG_BACKWARD) >= 0)
            avcodec_flush_buffers(cc);
        else
            have_target = 0; /* not seekable: the first picture is the answer */
    }
    AVFrame *last = av_frame_alloc();
    int packets = 0, frames = 0, got = 0;
    int reading = 1;
    while (!got && frames < FM_MAX_FRAMES) {
        if (reading) {
            r = av_read_frame(m->fc, pkt);
            if (r < 0 || ++packets > FM_MAX_PACKETS) {
                reading = 0;
                avcodec_send_packet(cc, NULL); /* flush */
            } else if (pkt->stream_index != idx) {
                av_packet_unref(pkt);
                continue;
            } else {
                r = avcodec_send_packet(cc, pkt);
                av_packet_unref(pkt);
                if (r < 0 && r != AVERROR(EAGAIN)) continue; /* a damaged packet is skipped */
            }
        }
        for (;;) {
            r = avcodec_receive_frame(cc, frame);
            if (r < 0) break;
            frames++;
            int64_t pts = frame->best_effort_timestamp;
            if (last) {
                av_frame_unref(last);
                av_frame_ref(last, frame);
            }
            if (!have_target || pts == AV_NOPTS_VALUE || pts >= target) {
                got = 1;
                break;
            }
            av_frame_unref(frame);
            if (frames >= FM_MAX_FRAMES) break;
        }
        if (!reading && r < 0) break; /* flushed and drained */
    }
    if (got)
        result = to_rgb(frame, max_side, w, h, err, errlen);
    else if (last && last->data[0])
        result = to_rgb(last, max_side, w, h, err, errlen); /* the nearest one before */
    else
        say(err, errlen, "no picture decoded", 0);
    av_frame_free(&last);
done:
    av_packet_free(&pkt);
    av_frame_free(&frame);
    avcodec_free_context(&cc);
    return result;
}

/* ------------------------------------------------------------------------------
 * Playback (API 2): a cursor over the recording that yields what it decodes in
 * slabs of media time -- pictures (RGB24) and sound (signed 16-bit, interleaved) --
 * for the application to draw and play. Nothing is rendered here: the sound is
 * converted from whatever FFmpeg decodes, never resampled (the player of the
 * interface does that), and a recording with more than two channels is mixed
 * down to two (an approximation, said as such).
 *
 * A slab is a byte string of items, each: u32 kind (1 picture, 2 sound), u32
 * payload length, i64 time in microseconds from the start of the recording,
 * u32 a, u32 b, then the payload. A picture: a = width, b = height, RGB24. A
 * sound: a = sample rate, b = channels (1 or 2), s16le. Little endian.
 * ---------------------------------------------------------------------------- */

#define FM_ITEM_HEADER 24
#define FM_PLAY_MAX_PACKETS 40000
#define FM_PLAY_MAX_BYTES (40 * 1024 * 1024)

typedef struct fm_player {
    fm_media *m;
    AVCodecContext *vc, *ac;
    int vidx, aidx;
    AVFrame *frame;
    AVPacket *pkt;
    int64_t discard_before; /* microseconds: what is decoded before is dropped */
    int reading;            /* 0 once the recording's end was reached and flushed */
    int vcount;             /* pictures decoded since the last seek, for `every` */
    int64_t audio_us;       /* where the sound goes on, for a frame with no time */
    int64_t frame_us;       /* the picture stream's frame duration, for the fast grid */
    int64_t next_emit_us;   /* fast play: the next picture is the first at or after this */
    int damaged;            /* errors met in the current slab (a damaged recording) */
} fm_player;

/* After this many errors in a row from the container with nothing read between,
 * the rest of the recording is taken as unreadable. */
#define FM_MAX_READ_ERRORS 400

/* Threads for the picture decoder: a heavy recording (a camera's 1080p at 40 Mb/s)
 * does not decode in real time on one. The sandboxes let a thread be made. */
#define FM_MAX_DECODE_THREADS 8

static AVCodecContext *open_decoder(AVStream *st, const AVCodec *codec, int threads) {
    AVCodecContext *cc = avcodec_alloc_context3(codec);
    if (!cc) return NULL;
    if (avcodec_parameters_to_context(cc, st->codecpar) < 0) {
        avcodec_free_context(&cc);
        return NULL;
    }
    cc->thread_count = threads;
    if (avcodec_open2(cc, codec, NULL) < 0) {
        avcodec_free_context(&cc);
        return NULL;
    }
    return cc;
}

FM_EXPORT void fm_player_close(fm_player *p) {
    if (!p) return;
    av_packet_free(&p->pkt);
    av_frame_free(&p->frame);
    avcodec_free_context(&p->vc);
    avcodec_free_context(&p->ac);
    free(p);
}

/* A player over the open recording: its best picture stream and its best sound
 * stream (either may be missing; a cover picture is not a picture stream).
 * `threads` is how many the picture decoder may use: the caller counts the
 * processors before its sandbox is on (the sandbox may refuse to say). */
FM_EXPORT fm_player *fm_player_open(fm_media *m, int threads, char *err, int errlen) {
    if (!m || !m->fc) {
        say(err, errlen, "not open", 0);
        return NULL;
    }
    fm_player *p = calloc(1, sizeof *p);
    if (!p) {
        say(err, errlen, "out of memory", 0);
        return NULL;
    }
    p->m = m;
    p->vidx = p->aidx = -1;
    /* What is before the start of the recording (an encoder's delay: a sound block that
     * begins at -25 ms) is not part of it. */
    p->discard_before = 0;
    p->next_emit_us = INT64_MIN;
    p->reading = 1;
    const AVCodec *vcodec = NULL, *acodec = NULL;
    int v = av_find_best_stream(m->fc, AVMEDIA_TYPE_VIDEO, -1, -1, &vcodec, 0);
    if (v >= 0 && vcodec && !(m->fc->streams[v]->disposition & AV_DISPOSITION_ATTACHED_PIC)) {
        if (threads < 1) threads = 1;
        if (threads > FM_MAX_DECODE_THREADS) threads = FM_MAX_DECODE_THREADS;
        p->vc = open_decoder(m->fc->streams[v], vcodec, threads);
        if (p->vc) {
            p->vidx = v;
            AVStream *vs = m->fc->streams[v];
            AVRational fr = vs->avg_frame_rate.num ? vs->avg_frame_rate : vs->r_frame_rate;
            p->frame_us = (fr.num > 0 && fr.den > 0) ? 1000000LL * fr.den / fr.num : 40000;
            if (p->frame_us < 1000) p->frame_us = 1000;
        }
    }
    int a = av_find_best_stream(m->fc, AVMEDIA_TYPE_AUDIO, -1, p->vidx, &acodec, 0);
    if (a >= 0 && acodec) {
        p->ac = open_decoder(m->fc->streams[a], acodec, 1);
        if (p->ac) p->aidx = a;
    }
    p->frame = av_frame_alloc();
    p->pkt = av_packet_alloc();
    if (!p->frame || !p->pkt) {
        say(err, errlen, "out of memory", 0);
        fm_player_close(p);
        return NULL;
    }
    if (p->vidx < 0 && p->aidx < 0) {
        say(err, errlen, "nothing to play (no picture or sound stream a decoder opens)", 0);
        fm_player_close(p);
        return NULL;
    }
    return p;
}

/* Puts the cursor at `time_us` (the keyframe before it; what is decoded before
 * the time itself is dropped). 0, or -1 when the recording cannot be sought
 * (then it is played from where it is). */
FM_EXPORT int fm_player_seek(fm_player *p, int64_t time_us) {
    if (!p) return -1;
    if (time_us < 0) time_us = 0;
    int idx = p->vidx >= 0 ? p->vidx : p->aidx;
    AVStream *st = p->m->fc->streams[idx];
    int64_t target = av_rescale_q(time_us, AV_TIME_BASE_Q, st->time_base);
    if (st->start_time != AV_NOPTS_VALUE) target += st->start_time;
    int r = av_seek_frame(p->m->fc, idx, target, AVSEEK_FLAG_BACKWARD);
    if (r < 0) return -1;
    if (p->vc) avcodec_flush_buffers(p->vc);
    if (p->ac) avcodec_flush_buffers(p->ac);
    p->discard_before = time_us;
    p->reading = 1;
    p->vcount = 0;
    p->audio_us = time_us;
    p->next_emit_us = INT64_MIN;
    return 0;
}

typedef struct fm_slab {
    uint8_t *data;
    size_t len, cap;
    int64_t first_us, last_us;
    int have_time;
    /* The slab's length in media time is told by the pictures when there are any
     * (the sound is read ahead of them, and a threaded decoder holds pictures back):
     * by the sound only for a recording without pictures. */
    int time_by_sound;
} fm_slab;

static int slab_room(fm_slab *s, size_t more) {
    if (s->len + more > FM_PLAY_MAX_BYTES) return 0;
    if (s->len + more > s->cap) {
        size_t cap = s->cap ? s->cap : 1 << 20;
        while (cap < s->len + more) cap *= 2;
        uint8_t *d = realloc(s->data, cap);
        if (!d) return 0;
        s->data = d;
        s->cap = cap;
    }
    return 1;
}

static void put_u32(uint8_t *d, uint32_t v) {
    d[0] = (uint8_t)v; d[1] = (uint8_t)(v >> 8); d[2] = (uint8_t)(v >> 16); d[3] = (uint8_t)(v >> 24);
}
static void put_i64(uint8_t *d, int64_t v) {
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; i++) d[i] = (uint8_t)(u >> (8 * i));
}

static void slab_note_time(fm_slab *s, int64_t us) {
    if (!s->have_time) { s->first_us = us; s->have_time = 1; }
    if (us > s->last_us) s->last_us = us;
}

static int64_t frame_us(const fm_player *p, const AVFrame *f, int idx, int64_t fallback) {
    AVStream *st = p->m->fc->streams[idx];
    int64_t ts = f->best_effort_timestamp;
    if (ts == AV_NOPTS_VALUE) return fallback;
    if (st->start_time != AV_NOPTS_VALUE) ts -= st->start_time;
    return av_rescale_q(ts, st->time_base, AV_TIME_BASE_Q);
}

/* One decoded picture appended to the slab (scaled like fm_frame's). */
static int slab_picture(fm_slab *s, const AVFrame *f, int max_side, int64_t us) {
    int w = 0, h = 0;
    char err[64];
    uint8_t *rgb = to_rgb(f, max_side, &w, &h, err, sizeof err);
    if (!rgb) return 0; /* a picture that does not convert is skipped */
    size_t n = (size_t)w * (size_t)h * 3;
    if (!slab_room(s, FM_ITEM_HEADER + n)) {
        free(rgb);
        return -1;
    }
    uint8_t *d = s->data + s->len;
    put_u32(d, 1); put_u32(d + 4, (uint32_t)n); put_i64(d + 8, us);
    put_u32(d + 16, (uint32_t)w); put_u32(d + 20, (uint32_t)h);
    memcpy(d + FM_ITEM_HEADER, rgb, n);
    s->len += FM_ITEM_HEADER + n;
    free(rgb);
    slab_note_time(s, us);
    return 1;
}

static float sample_of(const AVFrame *f, enum AVSampleFormat packed, int planar, int nch, int ch, int i) {
    const uint8_t *base = planar ? f->extended_data[ch] : f->extended_data[0];
    size_t at = planar ? (size_t)i : (size_t)i * nch + ch;
    switch (packed) {
    case AV_SAMPLE_FMT_U8: return ((int)((const uint8_t *)base)[at] - 128) / 128.0f;
    case AV_SAMPLE_FMT_S16: return ((const int16_t *)base)[at] / 32768.0f;
    case AV_SAMPLE_FMT_S32: return ((const int32_t *)base)[at] / 2147483648.0f;
    case AV_SAMPLE_FMT_FLT: return ((const float *)base)[at];
    case AV_SAMPLE_FMT_DBL: return (float)((const double *)base)[at];
    case AV_SAMPLE_FMT_S64: return (float)((const int64_t *)base)[at] / 9223372036854775808.0f;
    default: return 0.0f;
    }
}

static int16_t to_s16(float v) {
    if (v > 1.0f) v = 1.0f;
    if (v < -1.0f) v = -1.0f;
    return (int16_t)(v * 32767.0f);
}

/* One decoded sound frame appended to the slab as s16 (mono kept, else two
 * channels: the front pair, with the centre and the rear pair mixed in). */
static int slab_sound(fm_slab *s, const AVFrame *f, int64_t us, int64_t discard_before) {
    int nch = f->ch_layout.nb_channels;
    int rate = f->sample_rate;
    int n = f->nb_samples;
    if (nch <= 0 || rate < 1000 || rate > 400000 || n <= 0 || !f->extended_data) return 0;
    enum AVSampleFormat fmt = (enum AVSampleFormat)f->format;
    enum AVSampleFormat packed = av_get_packed_sample_fmt(fmt);
    int planar = av_sample_fmt_is_planar(fmt);
    int out_ch = nch == 1 ? 1 : 2;
    /* The part before the seek time is dropped. */
    int skip = 0;
    if (discard_before != INT64_MIN && us < discard_before) {
        int64_t drop = (discard_before - us) * rate / 1000000;
        if (drop >= n) return 0;
        skip = (int)drop;
        us = discard_before;
    }
    int count = n - skip;
    size_t bytes = (size_t)count * out_ch * 2;
    if (!slab_room(s, FM_ITEM_HEADER + bytes)) return -1;
    uint8_t *d = s->data + s->len;
    put_u32(d, 2); put_u32(d + 4, (uint32_t)bytes); put_i64(d + 8, us);
    put_u32(d + 16, (uint32_t)rate); put_u32(d + 20, (uint32_t)out_ch);
    int16_t *o = (int16_t *)(d + FM_ITEM_HEADER);
    for (int i = 0; i < count; i++) {
        int k = i + skip;
        float l, r = 0.0f;
        l = sample_of(f, packed, planar, nch, 0, k);
        if (out_ch == 2) {
            r = sample_of(f, packed, planar, nch, 1, k);
            if (nch >= 3) {
                float c = 0.7071f * sample_of(f, packed, planar, nch, 2, k);
                l += c;
                r += c;
            }
            if (nch >= 6) {
                l += 0.7071f * sample_of(f, packed, planar, nch, 4, k);
                r += 0.7071f * sample_of(f, packed, planar, nch, 5, k);
            }
            if (nch >= 3) {
                l *= 0.6f;
                r *= 0.6f;
            }
        }
        int16_t a = to_s16(l);
        uint8_t *q = (uint8_t *)o + (size_t)i * out_ch * 2;
        q[0] = (uint8_t)a; q[1] = (uint8_t)((uint16_t)a >> 8);
        if (out_ch == 2) {
            int16_t b = to_s16(r);
            q[2] = (uint8_t)b; q[3] = (uint8_t)((uint16_t)b >> 8);
        }
    }
    s->len += FM_ITEM_HEADER + bytes;
    if (s->time_by_sound) slab_note_time(s, us);
    return 1;
}

/* Drains the decoder's frames into the slab. Returns 0, or -1 when the slab is
 * full (the caller stops). */
static int drain(fm_player *p, fm_slab *s, int is_video, int every, int max_side, int want_audio) {
    AVCodecContext *cc = is_video ? p->vc : p->ac;
    int idx = is_video ? p->vidx : p->aidx;
    for (;;) {
        int r = avcodec_receive_frame(cc, p->frame);
        if (r < 0) {
            /* Nothing more for now (EAGAIN, the end of the stream) is not damage. */
            if (r != AVERROR(EAGAIN) && r != AVERROR_EOF) p->damaged++;
            return 0;
        }
        if (is_video) {
            int64_t us = frame_us(p, p->frame, idx, p->discard_before == INT64_MIN ? 0 : p->discard_before);
            if (p->discard_before == INT64_MIN || us >= p->discard_before) {
                /* Fast play shows a picture every `every` frame durations of media
                 * time (not one decoded picture in n: pictures a decoder is told to
                 * skip would stretch the speed). */
                int shown = every <= 1;
                if (!shown && (p->next_emit_us == INT64_MIN || us >= p->next_emit_us)) {
                    int64_t step = p->frame_us * every;
                    p->next_emit_us = p->next_emit_us == INT64_MIN ? us + step : p->next_emit_us + step;
                    if (p->next_emit_us <= us) p->next_emit_us = us + step;
                    shown = 1;
                }
                p->vcount++;
                if (shown && slab_picture(s, p->frame, max_side, us) < 0) {
                    av_frame_unref(p->frame);
                    return -1;
                }
                if (!shown) slab_note_time(s, us);
            }
        } else if (want_audio) {
            int64_t us = frame_us(p, p->frame, idx, p->audio_us);
            p->audio_us = us + (int64_t)p->frame->nb_samples * 1000000 / (p->frame->sample_rate > 0 ? p->frame->sample_rate : 1);
            if (slab_sound(s, p->frame, us, p->discard_before) < 0) {
                av_frame_unref(p->frame);
                return -1;
            }
        }
        av_frame_unref(p->frame);
    }
}

/* Decodes about `span_us` of the recording from the cursor and returns it as a
 * slab (malloc'd: fm_free it; `*len` its size). `every` shows one picture of n
 * (all are decoded); `keyframes_only` decodes only the key pictures (a fast
 * scan); `want_audio` 0 skips the sound. `*eof` is set when the end was reached.
 * NULL with `err` set on a failure that gives nothing. */
FM_EXPORT uint8_t *fm_player_next(fm_player *p, int64_t span_us, int every, int keyframes_only,
                        int want_audio, int max_side, size_t *len, int *eof, int *damaged,
                        char *err, int errlen) {
    if (!p) {
        say(err, errlen, "no player", 0);
        return NULL;
    }
    fm_slab s;
    memset(&s, 0, sizeof s);
    s.time_by_sound = p->vc == NULL;
    *len = 0;
    *eof = 0;
    *damaged = 0;
    p->damaged = 0;
    if (span_us < 1000) span_us = 1000;
    if (p->vc) {
        /* Fast play lightens the decoding: no loop filter (a visible but harmless
         * loss), and from one picture in four the pictures nothing refers to are
         * not decoded. */
        int fast = every > 1 || keyframes_only;
        p->vc->skip_loop_filter = fast ? AVDISCARD_ALL : AVDISCARD_DEFAULT;
        p->vc->skip_frame = keyframes_only ? AVDISCARD_NONKEY
                            : (every >= 4 ? AVDISCARD_NONREF : AVDISCARD_DEFAULT);
    }
    int packets = 0, full = 0, errors_in_a_row = 0;
    while (p->reading && !full) {
        if (s.have_time && s.last_us - s.first_us >= span_us) break;
        int r = av_read_frame(p->m->fc, p->pkt);
        if (++packets > FM_PLAY_MAX_PACKETS) break; /* too much for one slab: what was got is given */
        if (r < 0) {
            /* The end of the recording is the only thing that ends it: any other error
             * of the container (a damaged index entry, bad bytes) is counted and the
             * next packet is tried -- unless nothing but errors comes. */
            if (r != AVERROR_EOF && ++errors_in_a_row <= FM_MAX_READ_ERRORS) {
                p->damaged++;
                continue;
            }
            p->reading = 0;
            if (p->vc) { avcodec_send_packet(p->vc, NULL); drain(p, &s, 1, every, max_side, want_audio); }
            if (p->ac) { avcodec_send_packet(p->ac, NULL); drain(p, &s, 0, every, max_side, want_audio); }
            break;
        }
        errors_in_a_row = 0;
        if (p->pkt->stream_index == p->vidx && p->vc) {
            if (avcodec_send_packet(p->vc, p->pkt) < 0) p->damaged++; /* a damaged packet is skipped */
            full = drain(p, &s, 1, every, max_side, want_audio) < 0;
        } else if (p->pkt->stream_index == p->aidx && p->ac && want_audio) {
            if (avcodec_send_packet(p->ac, p->pkt) < 0) p->damaged++;
            full = drain(p, &s, 0, every, max_side, want_audio) < 0;
        }
        av_packet_unref(p->pkt);
    }
    *damaged = p->damaged;
    *eof = !p->reading;
    if (!s.data) {
        if (*eof) {
            /* The end, with nothing more: an empty slab. */
            s.data = malloc(1);
            if (!s.data) {
                say(err, errlen, "out of memory", 0);
                return NULL;
            }
            return s.data;
        }
        say(err, errlen, "nothing decoded", 0);
        return NULL;
    }
    *len = s.len;
    return s.data;
}
