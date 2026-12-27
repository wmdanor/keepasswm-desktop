/*
 *  Copyright (C) 2026 KeePassWM Contributors
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef KEEPASSWM_CORE_FFI_H
#define KEEPASSWM_CORE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Status code returned by every keepasswm_core C ABI function.
 * Any value other than KPWM_STATUS_OK indicates failure; callers must abort
 * the operation, leave state unchanged, and surface an error.
 */
typedef int32_t kpwm_status_t;

#ifdef __cplusplus
#define KPWM_STATUS_OK (static_cast<kpwm_status_t>(0))
#define KPWM_STATUS_BAD_INPUT (static_cast<kpwm_status_t>(1))
#define KPWM_STATUS_UNKNOWN_OP (static_cast<kpwm_status_t>(2))
#define KPWM_STATUS_INTERNAL_ERROR (static_cast<kpwm_status_t>(3))
#define KPWM_MAX_INPUT_BYTES (static_cast<size_t>(16777216))
#else
#define KPWM_STATUS_OK ((kpwm_status_t)0)
#define KPWM_STATUS_BAD_INPUT ((kpwm_status_t)1)
#define KPWM_STATUS_UNKNOWN_OP ((kpwm_status_t)2)
#define KPWM_STATUS_INTERNAL_ERROR ((kpwm_status_t)3)
#define KPWM_MAX_INPUT_BYTES ((size_t)16777216)
#endif

/**
 * Execute a core operation with a UTF-8 JSON request and return a UTF-8 JSON response.
 * On KPWM_STATUS_OK, caller owns (*out_ptr, *out_len) and MUST free it exactly once
 * via kpwm_core_free(*out_ptr, *out_len).
 */
kpwm_status_t kpwm_core_call(const uint8_t* input_ptr, size_t input_len, uint8_t** out_ptr, size_t* out_len);

/**
 * Free a buffer allocated by kpwm_core_call() or kpwm_core_version().
 * Passing (NULL, 0) is a safe no-op returning KPWM_STATUS_OK.
 */
kpwm_status_t kpwm_core_free(uint8_t* ptr, size_t len);

/**
 * Return library version metadata and supported operations as a UTF-8 JSON object.
 * On KPWM_STATUS_OK, caller owns (*out_ptr, *out_len) and MUST free it exactly once
 * via kpwm_core_free(*out_ptr, *out_len).
 */
kpwm_status_t kpwm_core_version(uint8_t** out_ptr, size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif // KEEPASSWM_CORE_FFI_H
