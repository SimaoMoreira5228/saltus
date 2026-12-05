const std = @import("std");

const c = @import("mbedtls");

const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Fingerprint = [2 * Sha256.digest_length]u8;

pub fn fingerprintOf(certificate: []const u8) Fingerprint {
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(certificate, &digest, .{});
    return std.fmt.bytesToHex(digest, .upper);
}

pub const Identity = struct {
    key_id: c.mbedtls_svc_key_id_t,
    key: c.mbedtls_pk_context,
    certificate: c.mbedtls_x509_crt,
    fingerprint: Fingerprint,

    pub fn generate(identity: *Identity) !void {
        if (c.psa_crypto_init() != c.PSA_SUCCESS) {
            return error.TlsFailed;
        }

        identity.key_id = 0;
        c.mbedtls_pk_init(&identity.key);
        c.mbedtls_x509_crt_init(&identity.certificate);
        errdefer identity.deinit();

        var attributes = std.mem.zeroes(c.psa_key_attributes_t);
        c.psa_set_key_type(&attributes, c.PSA_KEY_TYPE_ECC_KEY_PAIR(c.PSA_ECC_FAMILY_SECP_R1));
        c.psa_set_key_bits(&attributes, 256);
        c.psa_set_key_usage_flags(&attributes, c.PSA_KEY_USAGE_SIGN_HASH);
        c.psa_set_key_algorithm(&attributes, c.PSA_ALG_ECDSA(c.PSA_ALG_ANY_HASH));
        if (c.psa_generate_key(&attributes, &identity.key_id) != c.PSA_SUCCESS) {
            return error.TlsFailed;
        }

        try check(c.mbedtls_pk_wrap_psa(&identity.key, identity.key_id));
        try identity.selfSign();
    }

    pub fn deinit(identity: *Identity) void {
        c.mbedtls_x509_crt_free(&identity.certificate);
        c.mbedtls_pk_free(&identity.key);
        if (c.psa_destroy_key(identity.key_id) != c.PSA_SUCCESS) {
            std.log.debug("could not destroy the TLS key", .{});
        }
    }

    fn selfSign(identity: *Identity) !void {
        var writer: c.mbedtls_x509write_cert = undefined;
        c.mbedtls_x509write_crt_init(&writer);
        defer c.mbedtls_x509write_crt_free(&writer);

        const name = "CN=Saltus";
        c.mbedtls_x509write_crt_set_version(&writer, c.MBEDTLS_X509_CRT_VERSION_3);
        c.mbedtls_x509write_crt_set_md_alg(&writer, c.MBEDTLS_MD_SHA256);
        c.mbedtls_x509write_crt_set_subject_key(&writer, &identity.key);
        c.mbedtls_x509write_crt_set_issuer_key(&writer, &identity.key);
        try check(c.mbedtls_x509write_crt_set_subject_name(&writer, name));
        try check(c.mbedtls_x509write_crt_set_issuer_name(&writer, name));
        try check(c.mbedtls_x509write_crt_set_validity(&writer, "20000101000000", "20991231235959"));

        var serial = [_]u8{1};
        try check(c.mbedtls_x509write_crt_set_serial_raw(&writer, &serial, serial.len));

        var buffer: [1024]u8 = undefined;
        const length = c.mbedtls_x509write_crt_der(&writer, &buffer, buffer.len);
        if (length < 0) {
            return error.TlsFailed;
        }

        // NOTE: the certificate is written at the end of the buffer.
        const der = buffer[buffer.len - @as(usize, @intCast(length)) ..];
        try check(c.mbedtls_x509_crt_parse_der(&identity.certificate, der.ptr, der.len));
        identity.fingerprint = fingerprintOf(der);
    }
};

pub const Role = enum { client, server };

// NOTE: AES-GCM has hardware paths in mbedTLS and ChaCha20 has none, which it would list first.
const cipher_suites = [_]c_int{
    c.MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    0,
};

pub const Connection = struct {
    io: Io,
    stream: Io.net.Stream,
    socket_reader: Io.net.Stream.Reader,
    socket_writer: Io.net.Stream.Writer,
    config: c.mbedtls_ssl_config,
    ssl: c.mbedtls_ssl_context,
    canceled: bool,
    reader: Io.Reader,
    writer: Io.Writer,
    socket_buffer: [17 * 1024]u8,
    read_buffer: [32 * 1024]u8,
    write_buffer: [16 * 1024]u8,

    // NOTE: takes ownership of `stream`; `connection` points into itself and must not move.
    pub fn open(
        connection: *Connection,
        io: Io,
        stream: Io.net.Stream,
        identity: *Identity,
        role: Role,
    ) !void {
        errdefer stream.close(io);

        connection.io = io;
        connection.stream = stream;
        connection.socket_reader = stream.reader(io, &connection.socket_buffer);
        connection.socket_writer = stream.writer(io, &.{});
        connection.canceled = false;
        connection.reader = .{
            .vtable = &.{ .stream = read },
            .buffer = &connection.read_buffer,
            .seek = 0,
            .end = 0,
        };
        connection.writer = .{
            .vtable = &.{ .drain = drain },
            .buffer = &connection.write_buffer,
        };
        c.mbedtls_ssl_config_init(&connection.config);
        c.mbedtls_ssl_init(&connection.ssl);
        errdefer connection.free();

        try check(c.mbedtls_ssl_config_defaults(
            &connection.config,
            if (role == .client) c.MBEDTLS_SSL_IS_CLIENT else c.MBEDTLS_SSL_IS_SERVER,
            c.MBEDTLS_SSL_TRANSPORT_STREAM,
            c.MBEDTLS_SSL_PRESET_DEFAULT,
        ));
        c.mbedtls_ssl_conf_ciphersuites(&connection.config, &cipher_suites);
        try check(c.mbedtls_ssl_conf_own_cert(
            &connection.config,
            &identity.certificate,
            &identity.key,
        ));

        // SECURITY: LocalSend certificates are self-signed, so there is no chain to verify. A
        // client compares `peerFingerprint` instead; a server does not ask for a certificate.
        const authentication = if (role == .client)
            c.MBEDTLS_SSL_VERIFY_OPTIONAL
        else
            c.MBEDTLS_SSL_VERIFY_NONE;
        c.mbedtls_ssl_conf_authmode(&connection.config, authentication);

        try check(c.mbedtls_ssl_setup(&connection.ssl, &connection.config));
        if (role == .client) {
            try check(c.mbedtls_ssl_set_hostname(&connection.ssl, null));
        }
        c.mbedtls_ssl_set_bio(&connection.ssl, connection, sendBytes, receiveBytes, null);
    }

    pub fn handshake(connection: *Connection) !void {
        while (true) {
            const result = c.mbedtls_ssl_handshake(&connection.ssl);
            if (result == 0) {
                return;
            }
            if (!retried(result)) {
                return connection.failure();
            }
        }
    }

    pub fn peerFingerprint(connection: *Connection) !Fingerprint {
        const certificate = c.mbedtls_ssl_get_peer_cert(&connection.ssl) orelse {
            return error.TlsFailed;
        };
        const raw = certificate.*.raw;
        return fingerprintOf(raw.p[0..raw.len]);
    }

    pub fn close(connection: *Connection) void {
        if (!connection.canceled) {
            _ = c.mbedtls_ssl_close_notify(&connection.ssl);
        }
        connection.free();
        connection.stream.close(connection.io);
    }

    fn free(connection: *Connection) void {
        c.mbedtls_ssl_free(&connection.ssl);
        c.mbedtls_ssl_config_free(&connection.config);
    }

    fn failure(connection: *const Connection) error{ Canceled, TlsFailed } {
        return if (connection.canceled) error.Canceled else error.TlsFailed;
    }

    fn retried(result: c_int) bool {
        return result == c.MBEDTLS_ERR_SSL_WANT_READ or
            result == c.MBEDTLS_ERR_SSL_WANT_WRITE or
            result == c.MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET;
    }

    fn read(reader: *Io.Reader, writer: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const connection: *Connection = @alignCast(@fieldParentPtr("reader", reader));
        const target = limit.slice(try writer.writableSliceGreedy(1));

        while (true) {
            const result = c.mbedtls_ssl_read(&connection.ssl, target.ptr, target.len);
            if (result > 0) {
                writer.advance(@intCast(result));
                return @intCast(result);
            }
            if (result == 0 or result == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                return error.EndOfStream;
            }
            if (!retried(result)) {
                return error.ReadFailed;
            }
        }
    }

    fn drain(writer: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const connection: *Connection = @alignCast(@fieldParentPtr("writer", writer));
        try connection.writeRecords(writer.buffered());
        writer.end = 0;

        var written: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try connection.writeRecords(bytes);
            written += bytes.len;
        }

        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try connection.writeRecords(pattern);
            written += pattern.len;
        }

        return written;
    }

    fn writeRecords(connection: *Connection, bytes: []const u8) Io.Writer.Error!void {
        var rest = bytes;
        while (rest.len != 0) {
            const result = c.mbedtls_ssl_write(&connection.ssl, rest.ptr, rest.len);
            if (result > 0) {
                rest = rest[@intCast(result)..];
            } else if (!retried(result)) {
                return error.WriteFailed;
            }
        }
    }

    fn sendBytes(context: ?*anyopaque, data: [*c]const u8, length: usize) callconv(.c) c_int {
        const connection: *Connection = @ptrCast(@alignCast(context.?));
        const count = @min(length, std.math.maxInt(c_int));
        connection.socket_writer.interface.writeAll(data[0..count]) catch {
            if (connection.socket_writer.err) |err| {
                connection.canceled = connection.canceled or err == error.Canceled;
            }
            return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        };
        return @intCast(count);
    }

    fn receiveBytes(context: ?*anyopaque, data: [*c]u8, length: usize) callconv(.c) c_int {
        const connection: *Connection = @ptrCast(@alignCast(context.?));
        const reader = &connection.socket_reader.interface;
        const available = reader.peekGreedy(1) catch |err| {
            if (err == error.EndOfStream) {
                return 0;
            }
            if (connection.socket_reader.err) |cause| {
                connection.canceled = connection.canceled or cause == error.Canceled;
            }
            return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        };

        const count = @min(available.len, length, std.math.maxInt(c_int));
        @memcpy(data[0..count], available[0..count]);
        reader.toss(count);
        return @intCast(count);
    }
};

fn check(result: c_int) error{TlsFailed}!void {
    if (result != 0) {
        return error.TlsFailed;
    }
}
