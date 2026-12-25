/*!
Copyright (c) REBUILD <https://getrebuild.com/> and/or its owners. All rights reserved.

rebuild is dual-licensed under commercial and open source licenses (GPLv3).
See LICENSE and COMMERCIAL in the project root for license information.
*/

package com.rebuild.core.support.integration;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 锁住七牛下载路径：已解码的 + 不能被再次当成空格。
 */
class QiniuUrlsTest {

    @Test
    void keepsLiteralPlusWhenPathIsAlreadyDecoded() {
        assertEquals("rb/20261218/a%2Bb.pdf", QiniuUrls.encodeDownloadPath("rb/20261218/a+b.pdf"));
    }

    @Test
    void decodesPercentEscapesBeforeSigning() {
        assertEquals("rb/20261218/a%2Bb.pdf", QiniuUrls.encodeDownloadPath("rb/20261218/a%2Bb.pdf"));
        assertEquals("%E4%BD%9C%E5%93%81/%E8%8E%B2.jpg",
                QiniuUrls.encodeDownloadPath("%E4%BD%9C%E5%93%81/%E8%8E%B2.jpg"));
    }

    @Test
    void encodesSpacesAndKeepsFolderSeparators() {
        assertEquals("rb/foo%20bar.pdf", QiniuUrls.encodeDownloadPath("rb/foo bar.pdf"));
        assertEquals("rb/2026/report.pdf", QiniuUrls.encodeDownloadPath("rb/2026/report.pdf"));
    }

    @Test
    void encodeUrlLeavesBlankValuesAlone() {
        assertNull(QiniuUrls.encodeUrl(null));
        assertEquals("", QiniuUrls.encodeUrl(""));
        assertEquals("   ", QiniuUrls.encodeUrl("   "));
    }
}
