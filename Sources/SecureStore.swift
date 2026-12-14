import Foundation

/// The few files this app keeps on disk (CA key, CA certificate, encrypted captures) live in one
/// private directory. Nothing here ever holds a decrypted seed.
enum SecureStore {

    /// `~/Library/Application Support/AuthyMigrator`, readable by the current user only and
    /// excluded from Time Machine so the CA key does not end up in backups.
    static var directory: URL {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        var dir = base.appendingPathComponent("AuthyMigrator", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
        // Also tightens a directory that an older build created with default permissions.
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        return dir
    }

    /// Writes `data` with mode 0600, replacing any existing file at `url`.
    @discardableResult
    static func writePrivate(_ data: Data, to url: URL) -> Bool {
        let fm = FileManager.default
        try? fm.removeItem(at: url)
        return fm.createFile(atPath: url.path, contents: data,
                             attributes: [.posixPermissions: 0o600])
    }

    /// Overwrites the file with zeros, then deletes it.
    ///
    /// This is best effort: on APFS and on SSDs the old blocks can survive until the system
    /// reuses them, and local snapshots keep their own copy. It stops casual recovery, not forensics.
    static func wipeAndDelete(_ url: URL) {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        if let size = (try? fm.attributesOfItem(atPath: url.path))?[.size] as? NSNumber,
           size.intValue > 0, size.intValue <= 64 * 1024 * 1024,
           let handle = try? FileHandle(forWritingTo: url) {
            try? handle.write(contentsOf: Data(count: size.intValue))
            try? handle.synchronize()
            try? handle.close()
        }
        try? fm.removeItem(at: url)
    }
}
