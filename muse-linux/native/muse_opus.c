/*
 * libmuse_opus.so — Linux reimplementation of muse_opus.dll ABI.
 *
 * Matches the 4-function ABI observed in Muse for Windows 7.19.0:
 *   muse_opus_abi_version() -> 1
 *   muse_opus_create(sample_rate, bitrate, out_lookahead_48k)
 *   muse_opus_encode(enc, pcm, frame_size, out_buf, max_bytes)
 *   muse_opus_destroy(enc)
 */
#include <opus.h>
#include <stdint.h>
#include <stdlib.h>

struct muse_opus_encoder {
    OpusEncoder *enc;
    uint32_t sample_rate;
};

uint32_t muse_opus_abi_version(void) {
    return 1U;
}

struct muse_opus_encoder *muse_opus_create(
    int32_t sample_rate,
    int32_t bitrate,
    uint32_t *out_lookahead_48k
) {
    if (sample_rate <= 0 || bitrate <= 0) {
        return NULL;
    }

    int err = 0;
    OpusEncoder *enc = opus_encoder_create(sample_rate, 1, OPUS_APPLICATION_VOIP, &err);
    if (enc == NULL || err != OPUS_OK) {
        if (enc != NULL) {
            opus_encoder_destroy(enc);
        }
        return NULL;
    }

    if (opus_encoder_ctl(enc, OPUS_SET_BITRATE(bitrate)) != OPUS_OK ||
        opus_encoder_ctl(enc, OPUS_SET_VBR(1)) != OPUS_OK ||
        opus_encoder_ctl(enc, OPUS_SET_VBR_CONSTRAINT(1)) != OPUS_OK ||
        opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY(8)) != OPUS_OK ||
        opus_encoder_ctl(enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE)) != OPUS_OK ||
        opus_encoder_ctl(enc, OPUS_SET_INBAND_FEC(0)) != OPUS_OK ||
        opus_encoder_ctl(enc, OPUS_SET_DTX(0)) != OPUS_OK) {
        opus_encoder_destroy(enc);
        return NULL;
    }

    opus_int32 lookahead = 0;
    if (opus_encoder_ctl(enc, OPUS_GET_LOOKAHEAD(&lookahead)) != OPUS_OK || lookahead < 0) {
        opus_encoder_destroy(enc);
        return NULL;
    }

    struct muse_opus_encoder *handle = malloc(sizeof(*handle));
    if (handle == NULL) {
        opus_encoder_destroy(enc);
        return NULL;
    }

    handle->enc = enc;
    handle->sample_rate = (uint32_t)sample_rate;

    if (out_lookahead_48k != NULL) {
        uint64_t scaled = (uint64_t)(uint32_t)lookahead * 48000ULL;
        *out_lookahead_48k = (uint32_t)(scaled / (uint64_t)(uint32_t)sample_rate);
    }

    return handle;
}

int32_t muse_opus_encode(
    struct muse_opus_encoder *handle,
    const int16_t *pcm,
    int32_t frame_size,
    uint8_t *out_buf,
    int32_t max_bytes
) {
    if (handle == NULL || handle->enc == NULL || pcm == NULL ||
        out_buf == NULL || frame_size <= 0 || max_bytes <= 0) {
        return -1;
    }
    opus_int32 written = opus_encode(handle->enc, pcm, frame_size, out_buf, max_bytes);
    return written > 0 ? (int32_t)written : -1;
}

void muse_opus_destroy(struct muse_opus_encoder *handle) {
    if (handle == NULL) {
        return;
    }
    if (handle->enc != NULL) {
        opus_encoder_destroy(handle->enc);
        handle->enc = NULL;
    }
    free(handle);
}
