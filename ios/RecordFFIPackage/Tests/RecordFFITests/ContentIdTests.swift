import RecordFFI
import XCTest

final class ContentIdTests: XCTestCase {
    /// The content-CID vector from record-docs spec/fixtures/vectors/content-cid-vector.json (§2.3.1).
    func testContentIdMatchesSpecVector() throws {
        let contentId = try contentIdOfJson(json: #"{"hello":"world"}"#)
        XCTAssertEqual(
            contentId,
            "zBwWX8pQhjGaQLy57vXmwHUBxxMDeft5dzud3gari9HqUpFFzqEqfLLspwfCw7k9YSNz59f5JWJZnqP8eN8SDHwEEwrFk"
        )
    }

    func testInvalidJsonThrows() {
        XCTAssertThrowsError(try contentIdOfJson(json: "{"))
    }
}
