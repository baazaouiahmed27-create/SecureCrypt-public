import Foundation

/// Minimal byte-stream abstractions so the engine is independent of Foundation streams and testable on Linux.
public protocol ByteSource: AnyObject {
    /// Returns up to `max` bytes; an empty array means end of stream.
    func read(max: Int) throws -> [UInt8]
}
public protocol ByteSink: AnyObject {
    func write(_ bytes: [UInt8]) throws
    func flush() throws
}
extension ByteSink { public func flush() throws {} }

public final class MemorySource: ByteSource {
    private let data: [UInt8]; private var pos = 0
    public init(_ d: [UInt8]) { data = d }
    public func read(max: Int) throws -> [UInt8] {
        let n = Swift.min(max, data.count - pos)
        if n <= 0 { return [] }
        defer { pos += n }
        return Array(data[pos..<pos + n])
    }
}
public final class MemorySink: ByteSink {
    public private(set) var bytes = [UInt8]()
    public init() {}
    public func write(_ b: [UInt8]) throws { bytes.append(contentsOf: b) }
}
public final class FileSource: ByteSource {
    private let h: FileHandle
    public init(_ h: FileHandle) { self.h = h }
    public func read(max: Int) throws -> [UInt8] { Array(try h.read(upToCount: max) ?? Data()) }
}
public final class FileSink: ByteSink {
    private let h: FileHandle
    public init(_ h: FileHandle) { self.h = h }
    public func write(_ b: [UInt8]) throws { try h.write(contentsOf: Data(b)) }
    public func flush() throws { try h.synchronize() }
}

/// Reads exactly up to `n` bytes (loops over short reads). Result shorter than `n` means end of stream.
func readUpTo(_ s: ByteSource, _ n: Int) throws -> [UInt8] {
    var out = [UInt8](); out.reserveCapacity(n)
    while out.count < n {
        let r = try s.read(max: n - out.count)
        if r.isEmpty { break }
        out.append(contentsOf: r)
    }
    return out
}
