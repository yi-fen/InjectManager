# InjectManager application is compiled by Xcode; Theos is used only to stage
# the selected jailbreak layout and create the final Debian package.
THEOS_PACKAGE_SCHEME ?= rootless
THEOS_PACKAGE_DIR = $(CURDIR)/packages/$(THEOS_PACKAGE_SCHEME)
THEOS_LAYOUT_DIR = $(CURDIR)/Build/Packaging/layout

include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/package.mk
