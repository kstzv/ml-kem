// SPDX-License-Identifier: GPL-2.0 OR MIT
// Copyright (c) 2026 K.S.Zavertailo
#include "ml_kem_linux_kernel_port.h"
#include "ml_kem_core_header.h"

// Memory allocations and free memory
void *ml_kem_alloc(size_t size_alloc) { return kvzalloc(size_alloc, GFP_KERNEL); }
void ml_kem_free(void *ptr) { kvfree(ptr); }

// Get random bytes from kernel
int ml_kem_entropy(void *buf, size_t len)
{
	get_random_bytes((u8 *)buf, len);
	return 0;
}

// Memzero 
void ml_kem_memzero(void *ptr, size_t len)
{
	memzero_explicit(ptr, len);
}

// Functions for atomic operations
// Get slot
bool ml_kem_try_acquire_slot(ml_kem_atomic_t *slot)
{
    return atomic_cmpxchg(slot, 1, 0) == 1;
}

// Create atomic variable
void ml_kem_release_slot(ml_kem_atomic_t *slot)
{
    atomic_set_release(slot, 1);
}

// Free slot
void ml_kem_atomic_init_slot(ml_kem_atomic_t *slot)
{
    atomic_set_release(slot, 1);
}


// Error handling

// Error in create keys
struct ml_kem_general_keys_decaps_ctx *err_create_keys(const int err)
{
	if(err == -ML_KEM_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_KEM_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else if( err == -ML_KEM_SYSTEM_ENTROPY_FAILED) { return ERR_PTR(-EIO); }
	else if( err == -ML_KEM_CALLBACK_ENTROPY_FAILED) { return ERR_PTR(-EIO); }
	else if( err == -ML_KEM_EAGAIN) { return ERR_PTR(-EAGAIN); }
	else { return ERR_PTR(-EFAULT); }
}

// Error in imported keys
struct ml_kem_general_keys_decaps_ctx *err_create_object_from_imported_sk(const int err)
{
	if(err == -ML_KEM_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_KEM_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else { return ERR_PTR(-EFAULT); }
}

// Error in encaps
int err_encaps(const int err) { return err; }

// Error in decaps
int err_decaps(const int err) { return err; }

// Error in get poublic key
int err_get_pk(const int err) { return err; }

// Error in get private key
int err_get_sk(const int err) { return err; }

// Error in encaps pool
struct ml_kem_pool_encaps_ctx *err_create_encaps_pool(const int err)
{
	if(err == -ML_KEM_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_KEM_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else { return ERR_PTR(-EFAULT); }
}

struct ml_kem_general_keys_decaps_ctx *err_ml_kem_create_object_from_imported_seeds(const int err)
{
	if(err == -ML_KEM_EINVAL) { return ERR_PTR(-EINVAL); }
	else if( err == -ML_KEM_ENOMEM) { return ERR_PTR(-ENOMEM); }
	else { return ERR_PTR(-EFAULT); }
}

int err_ml_kem_get_seeds_sk(const int err) { return err; }
