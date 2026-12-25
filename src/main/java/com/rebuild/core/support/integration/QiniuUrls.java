/*!
Copyright (c) REBUILD <https://getrebuild.com/> and/or its owners. All rights reserved.

rebuild is dual-licensed under commercial and open source licenses (GPLv3).
See LICENSE and COMMERCIAL in the project root for license information.
*/

package com.rebuild.core.support.integration;

import cn.devezhao.commons.CodecUtils;
import org.apache.commons.lang.StringUtils;

/**
 * 七牛路径编码。独立于 {@link QiniuCloud}，避免单测拉起存储客户端。
 */
public final class QiniuUrls {

    private QiniuUrls() {
    }

    /**
     * URL 编码（中文或特殊字符）
     *
     * @param url
     * @return
     */
    public static String encodeUrl(String url) {
        if (StringUtils.isBlank(url)) return url;

        String[] urlSplit = url.split("/");
        for (int i = 0; i < urlSplit.length; i++) {
            String e = CodecUtils.urlEncode(urlSplit[i]);
            if (e.contains("+")) {
                e = e.replace("+", "%20");
            }
            urlSplit[i] = e;
        }
        return StringUtils.join(urlSplit, "/");
    }

    /**
     * 把请求路径编成七牛可签名的地址。容器可能已经解码，只有仍带 % 转义时才再解码，避免把 + 当成空格。
     *
     * @param filepath
     * @return
     */
    public static String encodeDownloadPath(String filepath) {
        String decoded = filepath;
        if (filepath != null && filepath.indexOf('%') >= 0) {
            try {
                decoded = CodecUtils.urlDecode(filepath);
            } catch (RuntimeException ignored) {
                decoded = filepath;
            }
        }
        return encodeUrl(decoded);
    }
}
