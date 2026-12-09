#ifndef CCOPYCAT_H
#define CCOPYCAT_H

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*HeadersCapturedCallback)(const char * _Nonnull jsonStr);

extern void RegisterCallback(HeadersCapturedCallback _Nullable cb);
extern int StartProxy(int preferredPort, const char * _Nonnull certFolderPath);
extern void StopProxy(void);

#ifdef __cplusplus
}
#endif

#endif /* CCOPYCAT_H */
