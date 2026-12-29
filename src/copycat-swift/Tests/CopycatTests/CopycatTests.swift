import CommonCrypto
import Foundation
import XCTest
@testable import Copycat

final class CopycatTests: XCTestCase {
    func testCapturedHeadersDecodesFullPayload() throws {
        let json = """
        {
            "EApiHeaders": {
                "os": "osx",
                "appver": "3.0.0",
                "buildver": 20260101
            },
            "Cookies": {
                "MUSIC_U": "secret-token",
                "os": "osx"
            },
            "Headers": {
                "User-Agent": "CopycatTest/1.0"
            }
        }
        """

        let captured = try CapturedHeaders(rawJSON: json)
        XCTAssertEqual(captured.eApiHeaders["os"]?.stringValue, "osx")
        XCTAssertEqual(captured.eApiHeaders["appver"]?.stringValue, "3.0.0")
        XCTAssertEqual(captured.eApiHeaders["buildver"]?.intValue, 20260101)
        XCTAssertEqual(captured.cookies["MUSIC_U"], "secret-token")
        XCTAssertEqual(captured.cookies["os"], "osx")
        XCTAssertEqual(captured.headers["User-Agent"], "CopycatTest/1.0")
        XCTAssertEqual(captured.rawJSON, json)
    }

    func testCapturedHeadersInvalidJSONThrows() {
        XCTAssertThrowsError(try CapturedHeaders(rawJSON: "{not valid json")) { error in
            guard case CopycatError.decodingFailed = error else {
                XCTFail("Expected decodingFailed, got \(error)")
                return
            }
        }
    }

    func testSidecarExecutableResolutionFromFramework() throws {
        let proxy = CopycatProxy()
        let helperURL = try proxy.resolveExecutableURL()
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: helperURL.path))
        XCTAssertEqual(helperURL.lastPathComponent, "copycat")
    }

    func testProxyLifecycleAndEndToEndCapture() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("copycat-tests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let proxy = CopycatProxy(certificateDirectory: tempDir)
        let capturedExpectation = expectation(description: "Sidecar captures decrypted /eapi/ payload")

        final class Box: @unchecked Sendable {
            var captured: CapturedHeaders?
        }
        let box = Box()

        proxy.onHeadersCaptured = { headers in
            box.captured = headers
            capturedExpectation.fulfill()
        }

        let port = try proxy.start(preferredPort: 0)
        defer { proxy.stop() }

        XCTAssertGreaterThan(port, 0)
        XCTAssertTrue(proxy.isRunning)
        XCTAssertEqual(proxy.port, port)
        XCTAssertTrue(FileManager.default.fileExists(atPath: proxy.caCertificateURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: proxy.caPrivateKeyURL.path))

        // Build an AES-128-ECB encrypted payload matching internal/proxy/eapi.go
        let innerHeader = #"{"os":"osx","appver":"1.2.3","requestId":"1700000000_0001"}"#
        let payloadObject: [String: String] = ["header": innerHeader]
        let payloadJSON = try String(data: JSONSerialization.data(withJSONObject: payloadObject), encoding: .utf8)!
        let plainText = "/api/test-36cd479b6b5-\(payloadJSON)-36cd479b6b5-digest"
        let encryptedHex = try encryptNceAes(plainText)
        let body = "params=\(encryptedHex)"

        let rawRequest = [
            "POST http://127.0.0.1:1/eapi/test HTTP/1.1",
            "Host: 127.0.0.1:1",
            "Cookie: MUSIC_U=unit-test-cookie; os=osx",
            "User-Agent: CopycatSwiftTest/1.0",
            "Accept: */*",
            "X-Extra-Noise: ignored",
            "Content-Type: application/x-www-form-urlencoded",
            "Content-Length: \(body.utf8.count)",
            "Connection: close",
            "",
            body,
        ].joined(separator: "\r\n")

        try sendRawTCP(host: "127.0.0.1", port: port, payload: Data(rawRequest.utf8))

        wait(for: [capturedExpectation], timeout: 5.0)

        let captured = try XCTUnwrap(box.captured)
        XCTAssertEqual(captured.eApiHeaders["os"]?.stringValue, "osx")
        XCTAssertEqual(captured.eApiHeaders["appver"]?.stringValue, "1.2.3")
        XCTAssertNil(captured.eApiHeaders["requestId"], "volatile requestId should be stripped")
        XCTAssertEqual(captured.cookies["MUSIC_U"], "unit-test-cookie")
        XCTAssertEqual(captured.cookies["os"], "osx")
        XCTAssertEqual(captured.headers, ["User-Agent": "CopycatSwiftTest/1.0"])

        proxy.stop()
        XCTAssertFalse(proxy.isRunning)
        XCTAssertNil(proxy.port)
    }

    private func encryptNceAes(_ plainText: String) throws -> String {
        let key = Array("e82ckenh8dichen8".utf8)
        var input = Array(plainText.utf8)
        let remainder = input.count % kCCBlockSizeAES128
        if remainder != 0 {
            input.append(contentsOf: repeatElement(UInt8(0), count: kCCBlockSizeAES128 - remainder))
        }

        var output = [UInt8](repeating: 0, count: input.count)
        var numBytesEncrypted = 0

        let status = CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionECBMode),
            key,
            key.count,
            nil,
            input,
            input.count,
            &output,
            output.count,
            &numBytesEncrypted
        )

        guard status == kCCSuccess else {
            throw NSError(domain: "CopycatTests", code: Int(status))
        }

        return output.prefix(numBytesEncrypted).map { String(format: "%02x", $0) }.joined()
    }

    private func sendRawTCP(host: String, port: Int, payload: Data) throws {
        var inputStream: InputStream?
        var outputStream: OutputStream?
        Stream.getStreamsToHost(withName: host, port: port, inputStream: &inputStream, outputStream: &outputStream)

        guard let out = outputStream, let inp = inputStream else {
            throw NSError(domain: "CopycatTests", code: -1)
        }

        out.open()
        inp.open()
        defer {
            out.close()
            inp.close()
        }

        try payload.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return }
            var remaining = rawBuffer.count
            var offset = 0
            while remaining > 0 {
                let written = out.write(base.advanced(by: offset), maxLength: remaining)
                if written <= 0 {
                    throw out.streamError ?? NSError(domain: "CopycatTests", code: -2)
                }
                remaining -= written
                offset += written
            }
        }
    }
}
