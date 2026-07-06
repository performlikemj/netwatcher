// nw-ai-report.swift
//
// Apple on-device Foundation Models CLI helper for Netwatcher.
//
// Reads a prompt from stdin, runs it through the on-device system language
// model, and prints a GitHub-flavored Markdown security report to stdout.
//
// Exit-code contract:
//   0  success        — Markdown report written to stdout
//   2  model unavailable — "MODEL_UNAVAILABLE: <reason>" written to stderr
//   3  generation error  — "MODEL_ERROR: <error>" written to stderr
//
// Usage:
//   echo "<monitoring data prompt>" | native/bin/nw-ai-report
//
// Requires macOS 26.0+ with Apple Intelligence enabled.

import Foundation
import FoundationModels

// API names verified against the installed SDK swiftinterface:
//   SystemLanguageModel.default                         -> SystemLanguageModel
//   SystemLanguageModel.availability                    -> Availability
//   Availability { case available; case unavailable(UnavailableReason) }
//   UnavailableReason { deviceNotEligible, appleIntelligenceNotEnabled, modelNotReady }
//   LanguageModelSession(instructions: String?)
//   session.respond(to: String) async throws -> Response<String>   (.content: String)

@available(macOS 26.0, *)
@main
struct NWAIReport {
    static let instructions = """
    You are a concise network security analyst reviewing home-network \
    monitoring data. Write a clear report in GitHub-flavored Markdown with \
    sections for a summary, notable alerts, device activity, and recommended \
    actions. Be factual; do not invent data not present in the input.
    """

    static func main() async {
        // 1. Confirm the on-device model is available before doing any work.
        switch SystemLanguageModel.default.availability {
        case .available:
            break
        case .unavailable(let reason):
            FileHandle.standardError.write(
                Data("MODEL_UNAVAILABLE: \(describe(reason))\n".utf8))
            exit(2)
        }

        // 2. Read the entire prompt from stdin.
        let promptData = FileHandle.standardInput.readDataToEndOfFile()
        let prompt = String(decoding: promptData, as: UTF8.self)

        // 3. Run a non-streaming generation and emit the Markdown report.
        let session = LanguageModelSession(instructions: instructions)
        do {
            let response = try await session.respond(to: prompt)
            print(response.content)
            exit(0)
        } catch {
            FileHandle.standardError.write(
                Data("MODEL_ERROR: \(error)\n".utf8))
            exit(3)
        }
    }

    static func describe(
        _ reason: SystemLanguageModel.Availability.UnavailableReason
    ) -> String {
        switch reason {
        case .deviceNotEligible:
            return "device not eligible for Apple Intelligence"
        case .appleIntelligenceNotEnabled:
            return "Apple Intelligence is not enabled in Settings"
        case .modelNotReady:
            return "model assets are still downloading or not yet ready"
        @unknown default:
            return "unknown reason"
        }
    }
}
