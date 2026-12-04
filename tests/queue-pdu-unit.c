/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>

#include "../lib/compat.h"
#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-raw.h"

static void unexpected_cb(struct smb2_context *smb2 _U_, int status _U_,
                          void *reply _U_, void *data _U_)
{
        assert(0 && "a rejected request must not deliver a callback");
}

static void completed(struct smb2_context *smb2, int status, void *reply _U_, void *data)
{
        int *calls = data;
        struct smb2_pdu *pdu;

        assert((uint32_t)status == SMB2_STATUS_SHUTDOWN);
        (*calls)++;
        pdu = smb2_cmd_echo_async(smb2, unexpected_cb, NULL);
        assert(pdu && smb2_queue_pdu_checked(smb2, pdu) == -EIO);
}

int main(void)
{
        struct smb2_context *smb2 = smb2_init_context();
        struct smb2_pdu *pdu;
        int calls = 0;

        assert(smb2);
        smb2_set_seal(smb2, 1);
        pdu = smb2_cmd_echo_async(smb2, completed, &calls);
        /* With no session keys, submission completes this callback inline. */
        assert(pdu && smb2_queue_pdu_checked(smb2, pdu) == 0 && calls == 1);
        smb2_destroy_context(smb2);
        assert(calls == 1);
        return 0;
}
