/* Offline checks for unlink of directory symlinks. LGPL-2.1-or-later. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../lib/compat.h"
#include "smb2.h"
#include "libsmb2.h"
#include "libsmb2-raw.h"
#include "libsmb2-private.h"
#include "portable-endian.h"

static const uint32_t original_tree = 11, other_tree = 22;
static const smb2_file_id opened_id = {1, 2, 3, 4, 5, 6, 7, 8};

enum operation { UNLINK_DIRECTORY, UNLINK_NO_TAG, UNLINK_TAG_EOF, UNLINK_TAG_TIMEOUT, UNLINK_LINK };

struct result {
        int completed;
        int status;
};

static void completed(struct smb2_context *smb2 _U_, int status, void *reply _U_, void *arg)
{
        struct result *result = arg;
        result->completed++;
        result->status = status;
}

static void reply(struct smb2_context *smb2, enum smb2_command command, uint32_t status,
                  void *data, struct result *result, int id_offset)
{
        struct smb2_pdu *pdu = smb2->waitqueue;

        assert(pdu && pdu->header.command == command && pdu->header.sync.tree_id == original_tree);
        if (id_offset >= 0) {
                assert(!memcmp(pdu->out.iov[1].buf + id_offset, opened_id, sizeof(opened_id)));
        }
        if (command == SMB2_SET_INFO) {
                assert(pdu->out.iov[1].buf[3] == SMB2_FILE_DISPOSITION_INFORMATION);
                assert(pdu->out.iov[2].buf[0] == 1);
        }
        if (smb2->passthrough) {
                pdu->cb(smb2, SMB2_STATUS_PENDING, NULL, pdu->cb_data);
                assert(result->completed == 0 && smb2->waitqueue == pdu);
        }
        smb2->waitqueue = pdu->next;
        pdu->next = NULL;
        pdu->cb(smb2, status, data, pdu->cb_data);
        smb2_free_pdu(smb2, pdu);
}

static void check_create_options(struct smb2_context *smb2, uint32_t expected)
{
        struct smb2_pdu *pdu = smb2->waitqueue;
        uint32_t flags;

        assert(pdu && pdu->header.command == SMB2_CREATE && pdu->out.iov[1].len >= 44);
        memcpy(&flags, pdu->out.iov[1].buf + 40, sizeof(flags));
        assert(le32toh(flags) == expected);
}

static void start_unlink(struct smb2_context *smb2, struct result *result, int retry_credits)
{
        smb2->credits = 32;
        assert(!smb2_select_tree_id(smb2, original_tree));
        assert(!smb2_unlink_async(smb2, "link", completed, result));
        assert(!smb2_select_tree_id(smb2, other_tree));
        check_create_options(smb2, SMB2_FILE_NON_DIRECTORY_FILE | SMB2_FILE_OPEN_REPARSE_POINT |
                             SMB2_FILE_DELETE_ON_CLOSE);
        reply(smb2, SMB2_CREATE, SMB2_STATUS_FILE_IS_A_DIRECTORY, NULL, result, -1);
        smb2->credits = retry_credits;
        reply(smb2, SMB2_CLOSE, SMB2_STATUS_FILE_IS_A_DIRECTORY, NULL, result, -1);
}

static void reply_open(struct smb2_context *smb2, struct result *result)
{
        struct smb2_create_reply created = {0};

        check_create_options(smb2, SMB2_FILE_DIRECTORY_FILE | SMB2_FILE_OPEN_REPARSE_POINT);
        memcpy(created.file_id, opened_id, sizeof(opened_id));
        reply(smb2, SMB2_CREATE, 0, &created, result, -1);
}

static void reply_tag(struct smb2_context *smb2, struct result *result, int is_link)
{
        struct smb2_query_info_reply query = {0};
        struct smb2_file_attribute_tag_info *tag = smb2_alloc_init(smb2, sizeof(*tag));

        assert(tag);
        tag->file_attributes = SMB2_FILE_ATTRIBUTE_DIRECTORY;
        if (is_link) {
                tag->file_attributes |= SMB2_FILE_ATTRIBUTE_REPARSE_POINT;
                tag->reparse_tag = SMB2_REPARSE_TAG_SYMLINK;
        }
        query.output_buffer = tag;
        reply(smb2, SMB2_QUERY_INFO, 0, &query, result, -1);
}

static void run(struct smb2_context *smb2, enum operation op)
{
        struct result result = {0};
        int expected = -EISDIR;

        start_unlink(smb2, &result, 32);
        reply_open(smb2, &result);

        if (op == UNLINK_NO_TAG) {
                reply(smb2, SMB2_QUERY_INFO, SMB2_STATUS_NOT_SUPPORTED, NULL, &result, -1);
        } else if (op == UNLINK_TAG_EOF) {
                reply(smb2, SMB2_QUERY_INFO, SMB2_STATUS_END_OF_FILE, NULL, &result, -1);
                expected = -EIO;
        } else if (op == UNLINK_TAG_TIMEOUT) {
                /* The CREATE reply gave us a FileId, so we can still close it. */
                assert(smb2->waitqueue && smb2->waitqueue->header.command == SMB2_QUERY_INFO);
                smb2->waitqueue->timeout = 1;
                smb2_timeout_pdus(smb2);
                expected = -ETIMEDOUT;
        } else {
                reply_tag(smb2, &result, op == UNLINK_LINK);
                if (op == UNLINK_LINK) {
                        reply(smb2, SMB2_SET_INFO, 0, NULL, &result, 16);
                        expected = 0;
                }
        }
        reply(smb2, SMB2_CLOSE, 0, NULL, &result, 8);
        assert(result.completed == 1 && result.status == expected && !smb2->waitqueue);
        assert(SMB2_VALID_SOCKET(smb2->fd));
}

static struct smb2_context *new_context(int sockets[2])
{
        struct smb2_context *smb2 = smb2_init_context();

        assert(smb2 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
        smb2->fd = sockets[0];
        assert(!smb2_connect_tree_id(smb2, original_tree));
        assert(!smb2_connect_tree_id(smb2, other_tree));
        return smb2;
}

static void check_timeout(enum smb2_command command, int sent)
{
        int sockets[2];
        struct smb2_context *smb2 = new_context(sockets);
        struct result result = {0};
        struct smb2_pdu *pdu;

        start_unlink(smb2, &result, command == SMB2_CREATE && !sent ? 0 : 32);
        if (command == SMB2_CLOSE) {
                reply_open(smb2, &result);
                reply_tag(smb2, &result, 1);
                smb2->credits = sent ? 32 : 0;
                reply(smb2, SMB2_SET_INFO, 0, NULL, &result, 16);
        }
        pdu = sent ? smb2->waitqueue : smb2->outqueue;
        assert(pdu && pdu->header.command == command);
        pdu->timeout = 1;
        if (sent && command == SMB2_CREATE) {
                assert(pdu->next && pdu->next->header.command == SMB2_QUERY_INFO);
                pdu->next->timeout = 1;
        }
        smb2_timeout_pdus(smb2);
        assert(result.completed == 1 && result.status == -ETIMEDOUT);
        assert(!smb2->outqueue && !smb2->waitqueue);
        assert(SMB2_VALID_SOCKET(smb2->fd) == (command == SMB2_CREATE && !sent));
        smb2_destroy_context(smb2);
        assert(result.completed == 1);
        close(sockets[1]);
}

int main(void)
{
        int sockets[2], passthrough;
        struct smb2_context *smb2 = new_context(sockets);
        enum operation op;

        for (passthrough = 0; passthrough <= 1; passthrough++) {
                smb2_set_passthrough(smb2, passthrough);
                for (op = UNLINK_DIRECTORY; op <= UNLINK_LINK; op++) {
                        run(smb2, op);
                }
        }
        smb2_destroy_context(smb2);
        close(sockets[1]);
        check_timeout(SMB2_CREATE, 0);
        check_timeout(SMB2_CREATE, 1);
        check_timeout(SMB2_CLOSE, 0);
        check_timeout(SMB2_CLOSE, 1);
        return 0;
}
