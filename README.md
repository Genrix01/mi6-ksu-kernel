# 小米 6（`sagit`）官方 LineageOS 22.2 干净 SukiSU-Nova 内核云端编译仓库

本仓库完全公开透明，仅做以下三件事：
1. 直接从 LineageOS 官方下载 `sagit` 最新版 `LineageOS 22.2`（Android 15）官方 `boot.img` 并校验 SHA256，提取官方原版全部驱动配置（4937 行 `.config`）、原版全部 3 个设备树（DTB）与原版 ramdisk；
2. 拉取 LineageOS 官方内核源码（`LineageOS/android_kernel_xiaomi_msm8998` `lineage-22.2` 分支）和开源的 `SukiSU-Nova`（`builtin` 分支），仅打上 4.4 老内核必需的标准 KSU 手动挂钩与兼容补丁；
3. 自动编译并打包成与官方系统 100% 匹配的 `boot_sagit_los222_*_sukisu_nova.img` 启动镜像，并反向自检校验。
