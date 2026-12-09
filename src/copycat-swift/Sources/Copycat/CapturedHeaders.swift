import Foundation

public enum JSONValue: Sendable, Equatable, Codable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let boolVal = try? container.decode(Bool.self) {
            self = .bool(boolVal)
        } else if let intVal = try? container.decode(Int.self) {
            self = .int(intVal)
        } else if let doubleVal = try? container.decode(Double.self) {
            self = .double(doubleVal)
        } else if let stringVal = try? container.decode(String.self) {
            self = .string(stringVal)
        } else if let arrayVal = try? container.decode([JSONValue].self) {
            self = .array(arrayVal)
        } else if let objectVal = try? container.decode([String: JSONValue].self) {
            self = .object(objectVal)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let v): try container.encode(v)
        case .int(let v): try container.encode(v)
        case .double(let v): try container.encode(v)
        case .bool(let v): try container.encode(v)
        case .object(let v): try container.encode(v)
        case .array(let v): try container.encode(v)
        case .null: try container.encodeNil()
        }
    }

    public var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    public var intValue: Int? {
        if case .int(let value) = self { return value }
        return nil
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let value): return value
        case .int(let value): return Double(value)
        default: return nil
        }
    }

    public var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    public var objectValue: [String: JSONValue]? {
        if case .object(let value) = self { return value }
        return nil
    }

    public var arrayValue: [JSONValue]? {
        if case .array(let value) = self { return value }
        return nil
    }
}

public struct CapturedHeaders: Sendable, Equatable {
    public let eApiHeaders: [String: JSONValue]
    public let cookies: [String: String]
    public let headers: [String: String]
    public let rawJSON: String

    public init(
        eApiHeaders: [String: JSONValue] = [:],
        cookies: [String: String] = [:],
        headers: [String: String] = [:],
        rawJSON: String
    ) {
        self.eApiHeaders = eApiHeaders
        self.cookies = cookies
        self.headers = headers
        self.rawJSON = rawJSON
    }

    public init(rawJSON: String) throws {
        guard let data = rawJSON.data(using: .utf8) else {
            throw CopycatError.invalidPayload
        }

        let payload: RawPayload
        do {
            payload = try JSONDecoder().decode(RawPayload.self, from: data)
        } catch {
            throw CopycatError.decodingFailed(error.localizedDescription)
        }

        self.eApiHeaders = payload.eApiHeaders ?? [:]
        self.cookies = payload.cookies ?? [:]
        self.headers = payload.headers ?? [:]
        self.rawJSON = rawJSON
    }

    private struct RawPayload: Decodable {
        let eApiHeaders: [String: JSONValue]?
        let cookies: [String: String]?
        let headers: [String: String]?

        enum CodingKeys: String, CodingKey {
            case eApiHeaders = "EApiHeaders"
            case cookies = "Cookies"
            case headers = "Headers"
        }
    }
}
