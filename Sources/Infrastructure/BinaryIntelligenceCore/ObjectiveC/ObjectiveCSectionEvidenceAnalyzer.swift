import Foundation

/// Migrated section-identity interpretation. This is section-presence evidence only;
/// it does not claim class, selector, category, protocol, or provider ownership resolution.
struct ObjectiveCSectionEvidenceAnalyzer: Sendable {
    private let recognized: Set<String> = [
        "__objc_classlist", "__objc_catlist", "__objc_protolist", "__objc_imageinfo",
        "__objc_selrefs", "__objc_classrefs", "__objc_const", "__objc_data",
        "__objc_methname", "__objc_methtype", "__objc_ivar", "__objc_superrefs",
        "__objc_nlclslist", "__objc_nlcatlist"
    ]

    func analyze(architecture: String, sectionIdentities: [String]) -> ObjectiveCSectionEvidence {
        let matches = sectionIdentities.compactMap { identity -> String? in
            let section = identity.split(separator: ",", maxSplits: 1).last.map(String.init) ?? identity
            return recognized.contains(section) ? identity : nil
        }
        return ObjectiveCSectionEvidence(architecture: architecture,
            sectionIdentities: sectionIdentities,
            recognizedObjectiveCSections: matches,
            hasObjectiveCSectionEvidence: !matches.isEmpty,
            confidence: .observed)
    }
}
