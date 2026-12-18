package com.rebuild.web.user.signup;

import cn.devezhao.bizz.security.member.NoMemberFoundException;
import cn.devezhao.bizz.security.member.Role;
import cn.devezhao.commons.CodecUtils;
import cn.devezhao.persist4j.Record;
import cn.devezhao.persist4j.engine.ID;
import com.rebuild.core.Application;
import com.rebuild.core.metadata.EntityHelper;
import com.rebuild.core.privileges.UserService;
import com.rebuild.core.privileges.UserStore;
import com.rebuild.core.privileges.bizz.Department;
import com.rebuild.core.privileges.bizz.User;
import com.rebuild.utils.BlockList;
import com.rebuild.utils.CommonsUtils;
import org.apache.commons.lang.StringUtils;

/**
 * 统一登录按邮箱匹配 WMS 用户。没有本地账号时，按配置的部门和角色自动创建。
 */
public final class SsoUserProvisioner {

    private SsoUserProvisioner() {
    }

    public static User ensureUser(String email) {
        String normalized = StringUtils.trimToEmpty(email).toLowerCase();
        if (StringUtils.isBlank(normalized)) {
            throw new IllegalStateException("统一登录未返回邮箱");
        }

        UserStore store = Application.getUserStore();
        try {
            return store.getUserByEmail(normalized);
        } catch (NoMemberFoundException ignored) {
            return createUser(normalized);
        }
    }

    private static User createUser(String email) {
        ID deptId = findDeptId(SsoOidcClient.defaultDeptName());
        ID roleId = findRoleId(SsoOidcClient.defaultRoleName());

        Record record = EntityHelper.forNew(EntityHelper.User, UserService.SYSTEM_USER);
        record.setString("email", email);
        record.setString("loginName", allocateLoginName(email));
        record.setString("fullName", displayName(email));
        record.setString("password", "Rb!" + CodecUtils.randomCode(8) + "aA1");
        record.setID("deptId", deptId);
        record.setID("roleId", roleId);
        record.setBoolean("isDisabled", Boolean.FALSE);

        try {
            ID userId = Application.getBean(UserService.class).createSsoUser(record);
            return Application.getUserStore().getUser(userId);
        } catch (RuntimeException ex) {
            try {
                return Application.getUserStore().getUserByEmail(email);
            } catch (NoMemberFoundException ignored) {
                throw ex;
            }
        }
    }

    private static ID findRoleId(String roleName) {
        Role matched = null;
        for (Role role : Application.getUserStore().getAllRoles()) {
            if (role == null || !roleName.equals(role.getName())) continue;
            if (role.isDisabled()) {
                throw new IllegalStateException("统一登录默认角色已停用，请管理员检查");
            }
            if (matched != null) {
                throw new IllegalStateException("统一登录默认角色不唯一，请管理员检查");
            }
            matched = role;
        }
        if (matched == null) {
            throw new IllegalStateException("统一登录默认角色不存在，请管理员检查");
        }
        return (ID) matched.getIdentity();
    }

    private static ID findDeptId(String deptName) {
        Department matched = null;
        for (Department dept : Application.getUserStore().getAllDepartments()) {
            if (dept == null || !deptName.equals(dept.getName())) continue;
            if (dept.isDisabled()) {
                throw new IllegalStateException("统一登录默认部门已停用，请管理员检查");
            }
            if (matched != null) {
                throw new IllegalStateException("统一登录默认部门不唯一，请管理员检查");
            }
            matched = dept;
        }
        if (matched == null) {
            throw new IllegalStateException("统一登录默认部门不存在，请管理员检查");
        }
        return (ID) matched.getIdentity();
    }

    static String allocateLoginName(String email) {
        String base = loginNameBase(email);
        String candidate = base;
        int suffix = 2;
        while (Application.getUserStore().existsUser(candidate)) {
            candidate = base + suffix;
            suffix++;
            if (suffix > 1000) {
                throw new IllegalStateException("无法生成可用的 WMS 登录名");
            }
        }
        return candidate;
    }

    static String loginNameBase(String email) {
        String local = email;
        int at = email.indexOf('@');
        if (at > 0) local = email.substring(0, at);

        StringBuilder cleaned = new StringBuilder();
        for (int i = 0; i < local.length(); i++) {
            char ch = local.charAt(i);
            if (isLoginChar(ch)) cleaned.append(ch);
        }

        String base = cleaned.toString();
        if (base.length() < 4) base = "sso" + base;
        if (base.length() < 4 || !CommonsUtils.isPlainText(base) || BlockList.isBlock(base)) {
            base = "ssouser";
        }
        return base;
    }

    private static boolean isLoginChar(char ch) {
        return (ch >= 'A' && ch <= 'Z')
                || (ch >= 'a' && ch <= 'z')
                || (ch >= '0' && ch <= '9')
                || ch == '_'
                || ch == '-'
                || (ch >= 0x4e00 && ch <= 0x9fa5);
    }

    private static String displayName(String email) {
        int at = email.indexOf('@');
        String local = at > 0 ? email.substring(0, at) : email;
        return StringUtils.defaultIfBlank(local, email);
    }
}
