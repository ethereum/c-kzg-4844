/*
 * Copyright 2024 Benjamin Edgington
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "eip7594/recovery.h"
#include "common/alloc.h"
#include "common/fr.h"
#include "common/utils.h"
#include "eip7594/cell.h"
#include <string.h> /* For memcpy */

/**
 * Transform between bit-reversed evaluations and natural-order coefficients.
 * Inverse DIT skips all-zero inputs, forward DIF skips unneeded outputs.
 * Both transforms are unnormalized. Each block covers whole cells or lies
 * within one cell, so two prefix counts suffice to decide whether to skip it.
 *
 * @param[in,out]   a               Full extended domain, transformed in place
 * @param[in]       roots           Reverse roots for inverse, forward roots otherwise
 * @param[in]       missing_prefix  Entry i counts missing cells with index below i
 * @param[in]       inverse         True for the inverse transform
 */
static void recovery_fft(fr_t *a, const fr_t *roots, const size_t *missing_prefix, bool inverse) {
    const size_t n = FIELD_ELEMENTS_PER_EXT_BLOB;
    const size_t width = FIELD_ELEMENTS_PER_CELL;
    for (size_t len = inverse ? 2 : n; len >= 2 && len <= n; len = inverse ? len * 2 : len / 2) {
        size_t half = len / 2;
        size_t stride = n / len;
        for (size_t start = 0; start < n; start += len) {
            size_t lo = start / width;
            size_t hi = (start + len + width - 1) / width;
            size_t missing = missing_prefix[hi] - missing_prefix[lo];
            if (inverse ? missing == hi - lo : missing == 0) continue;

            for (size_t j = 0; j < half; j++) {
                fr_t *u = &a[start + j];
                fr_t *v = &a[start + j + half];
                const fr_t *w = &roots[j * stride];
                fr_t x = *u;
                if (inverse && j != 0) fr_mul(v, v, w);
                fr_add(u, &x, v);
                fr_sub(v, &x, v);
                if (!inverse && j != 0) fr_mul(v, v, w);
            }
        }
    }
}

/**
 * Recover missing cells in bit-reversed order. Use identical or disjoint buffers.
 * For cell i all points x share z_i = x^width. Let
 *
 *   Z(X) = product over missing i of (X^width - z_i).
 *
 * Interpolate G of degree < n from the known values times Z and zero elsewhere.
 * Z divides G since all its roots are distinct and G vanishes at each one.
 * For valid input G = P Z since deg(P Z) < n. Even for inconsistent inputs,
 * G/Z is the same interpolant obtained by division over a coset.
 *
 * At a missing point, (G/Z)(x) = x G'(x) / (x Z'(x)). The denominator
 * is constant within each cell, so we only need one batch inversion.
 *
 * @param[out]  reconstructed_data_out  Full extended domain in cell order
 * @param[in]   cell_indices            Indices of the available cells
 * @param[in]   num_cells               Number of available cells, at least half and less than all
 * @param[in]   cells                   Full domain with available cells at their original offsets
 * @param[in]   s                       The trusted setup
 */
C_KZG_RET recover_cells(
    fr_t *reconstructed_data_out,
    const uint64_t *cell_indices,
    size_t num_cells,
    fr_t *cells,
    const KZGSettings *s
) {
    const size_t n = FIELD_ELEMENTS_PER_EXT_BLOB;
    const size_t width = FIELD_ELEMENTS_PER_CELL;
    bool known[CELLS_PER_EXT_BLOB] = {false};
    size_t prefix[CELLS_PER_EXT_BLOB + 1] = {0};
    fr_t z[CELLS_PER_EXT_BLOB];
    fr_t divisor[CELLS_PER_EXT_BLOB];
    fr_t prior[CELLS_PER_EXT_BLOB];
    fr_t product = FR_ONE;
    fr_t normalization;
    fr_t *g = NULL;

    if (num_cells < CELLS_PER_BLOB || num_cells >= CELLS_PER_EXT_BLOB) return C_KZG_BADARGS;
    for (size_t i = 0; i < num_cells; i++) {
        uint64_t id = cell_indices[i];
        if (id >= CELLS_PER_EXT_BLOB || known[id]) return C_KZG_BADARGS;
        known[id] = true;
    }
    for (size_t i = 0; i < CELLS_PER_EXT_BLOB; i++) {
        /* Raising a cell point to width removes the within-cell part of its exponent. */
        z[i] = s->roots_of_unity[width * reverse_bits_limited(CELLS_PER_EXT_BLOB, i)];
        prefix[i + 1] = prefix[i] + !known[i];
    }

    /* new_fr_array zeroes the missing entries. */
    C_KZG_RET ret = new_fr_array(&g, n);
    if (ret != C_KZG_OK) return ret;
    fr_from_uint64(&normalization, n * width);
    for (size_t i = 0; i < CELLS_PER_EXT_BLOB; i++) {
        fr_t weight = FR_ONE;
        for (size_t j = 0; j < CELLS_PER_EXT_BLOB; j++) {
            if (known[j] || i == j) continue;
            fr_t diff;
            fr_sub(&diff, &z[i], &z[j]);
            fr_mul(&weight, &weight, &diff);
        }
        if (known[i]) {
            size_t offset = i * width;
            if (reconstructed_data_out != cells) {
                memcpy(&reconstructed_data_out[offset], &cells[offset], width * sizeof(fr_t));
            }
            for (size_t j = offset; j < offset + width; j++) {
                fr_mul(&g[j], &cells[j], &weight);
            }
        } else {
            /* n x Z'(x) = n width z_i product_{missing j != i} (z_i - z_j). */
            fr_mul(&divisor[i], &weight, &z[i]);
            fr_mul(&divisor[i], &divisor[i], &normalization);
            prior[i] = product;
            fr_mul(&product, &product, &divisor[i]);
        }
    }

    /* Multiplying coefficient k by k gives the coefficients of X G'(X). */
    recovery_fft(g, s->reverse_roots_of_unity, prefix, true);
    fr_t k = FR_ZERO;
    for (size_t i = 0; i < n; i++) {
        fr_mul(&g[i], &g[i], &k);
        fr_add(&k, &k, &FR_ONE);
    }
    recovery_fft(g, s->roots_of_unity, prefix, false);

    /* Undo the unnormalized inverse FFT together with the derivative scaling. */
    fr_inv(&product, &product);
    for (size_t i = CELLS_PER_EXT_BLOB; i-- > 0;) {
        if (known[i]) continue;
        fr_t inv;
        fr_mul(&inv, &prior[i], &product);
        fr_mul(&product, &product, &divisor[i]);
        for (size_t j = i * width; j < (i + 1) * width; j++) {
            fr_mul(&reconstructed_data_out[j], &g[j], &inv);
        }
    }

    c_kzg_free(g);
    return C_KZG_OK;
}
