#ifndef COPYCAT_HELPER_H
#define COPYCAT_HELPER_H

#ifdef __cplusplus
extern "C" {
#endif

/// Anchor symbol exported by CopycatHelper.framework so SwiftPM/Xcode preserves the
/// framework linkage and runtime code can locate Helpers/copycat via dladdr.
extern void copycat_helper_anchor(void);

#ifdef __cplusplus
}
#endif

#endif /* COPYCAT_HELPER_H */
