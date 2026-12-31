# InjectManager 0.1.37 Build137 DEB 打包源码

本目录是用于公开仓库和 GitHub Actions 在线生成 RootHide DEB 的最小源码快照，只包含 App、核心 Swift 源码、C Bridge、签名与打包脚本、XcodeGen 配置和直接组装 DEB 所需文件。

## 在线构建

推送后在 GitHub Actions 中手动运行 **InjectManager Build137 Roothide DEB** workflow。

当前流水线产出：

- `InjectManager_0.1.37-137_roothide.deb`
- SHA256、包内容、依赖库、签名 entitlement 和包校验报告

## 本地打包要求

必须在 macOS 上执行，并安装：

- Xcode 与 iOS SDK
- XcodeGen
- ldid
- dpkg

核心步骤：

```bash
Build/Scripts/build-archive-deps-ios.sh
xcodegen generate --spec project.yml
xcodebuild -project InjectManager.xcodeproj -scheme InjectManager \
  -configuration Release -sdk iphoneos \
  -destination 'generic/platform=iOS' -derivedDataPath build \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO

Build/Scripts/sign-app-ldid.sh \
  build/Build/Products/Release-iphoneos/InjectManager.app roothide

Build/Scripts/prepare-theos-package.sh \
  build/Build/Products/Release-iphoneos/InjectManager.app roothide

dpkg-deb --build --root-owner-group Build/Packaging/layout \
  InjectManager_0.1.37-137_roothide.deb
```

## 范围说明

此最小公开快照未包含 XCTest 源码、测试夹具、构建日志、架构文档和历史研究资料，因此 workflow 不执行 `swift test`。这只表示该快照面向快速出包，不代表单元测试被永久废弃；完整开发仓库仍可保留测试目标和测试夹具。

`Build/Tests/test-deb-validator.sh` 是打包脚本的自包含契约测试，可在 macOS 本地执行；当前快速出包 workflow 未挂载该宿主侧自测步骤。
