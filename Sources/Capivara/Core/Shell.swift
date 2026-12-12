import Foundation

enum Shell {
    struct Result {
        var out: String
        var err: String
        var status: Int32
    }

    /// Runs a binary directly (no shell interpretation) with a timeout.
    @discardableResult
    static func run(_ path: String, _ args: [String] = [], timeout: TimeInterval = 30) -> Result {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return Result(out: "", err: "\(error)", status: -1) }

        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
            if p.isRunning { p.terminate() }
        }

        var errData = Data()
        let errGroup = DispatchGroup()
        errGroup.enter()
        DispatchQueue.global().async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            errGroup.leave()
        }
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        errGroup.wait()
        p.waitUntilExit()
        return Result(out: String(decoding: outData, as: UTF8.self),
                      err: String(decoding: errData, as: UTF8.self),
                      status: p.terminationStatus)
    }

    static func out(_ path: String, _ args: [String] = [], timeout: TimeInterval = 30) -> String {
        run(path, args, timeout: timeout).out
    }

    /// Single-quote a string for /bin/sh.
    static func q(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Runs a shell command with administrator privileges (macOS shows its own password dialog).
    /// Must be called on the main thread.
    static func runAsAdmin(_ command: String) -> (ok: Bool, message: String) {
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"\(escaped)\" with administrator privileges"
        var error: NSDictionary?
        guard let script = NSAppleScript(source: source) else { return (false, "Falha ao preparar o comando.") }
        script.executeAndReturnError(&error)
        if let error {
            return (false, (error[NSAppleScript.errorMessage] as? String) ?? "Erro desconhecido")
        }
        return (true, "")
    }
}
