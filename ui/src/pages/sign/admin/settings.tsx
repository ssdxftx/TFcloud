import { Button } from "@heroui/button";
import { Card, CardBody, CardHeader } from "@heroui/card";
import { Input, Textarea } from "@heroui/input";
import { Select, SelectItem } from "@heroui/select";
import { Spinner } from "@heroui/spinner";
import { Switch } from "@heroui/switch";
import { Tab, Tabs } from "@heroui/tabs";
import { useEffect, useState } from "react";
import { toast } from "react-hot-toast";
import {
  LuGlobe,
  LuMegaphone,
  LuSave,
  LuSettings2,
  LuShieldCheck,
} from "react-icons/lu";

import { apiRequest } from "@/api/client";
import type { SiteSettings } from "@/types/sign";
import { errorMessage } from "@/utils/sign";

const defaults: SiteSettings = {
  name: "",
  title: "",
  description: "",
  base_url: "",
  logo_url: "",
  home_background_url: "",
  home_background_type: "auto",
  contact_email: "",
  icp_number: "",
  announcement: "",
  home_announcement: "",
  dashboard_announcement: "",
  maintenance_mode: false,
  registration_enabled: false,
  login_challenge_enabled: true,
  registration_challenge_enabled: true,
  registration_email_verification: true,
  qq_login_enabled: false,
  qq_auto_register: true,
  qq_login_provider: "relay",
  qq_app_id: "",
  qq_app_key: "",
  qq_app_key_configured: false,
  qq_callback_url: "",
  qq_relay_authorize_url: "",
  qq_relay_decode_key: "",
  qq_relay_decode_key_configured: false,
  qq_relay_app_secret: "",
  qq_relay_app_secret_configured: false,
  qq_relay_client_id: "",
  qq_relay_client_secret: "",
  qq_relay_client_secret_configured: false,
  qq_relay_login_url: "",
  qq_relay_application_status: "unconfigured",
  qq_relay_installation_id: "",
  qq_relay_verification_expires_at: "",
};

function normalizeSiteSettings(site: SiteSettings): SiteSettings {
  const legacyAnnouncement = site.announcement?.trim() || "";
  return {
    ...site,
    home_announcement: site.home_announcement?.trim() || legacyAnnouncement,
    dashboard_announcement: site.dashboard_announcement?.trim() || legacyAnnouncement,
    qq_callback_url: site.qq_callback_url?.trim() || `${window.location.origin}/api/auth/qq/callback`,
  };
}

export default function AdminSettingsPage() {
  const [form, setForm] = useState<SiteSettings>(defaults);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    apiRequest<SiteSettings>({ url: "/admin/settings/site" })
      .then((site) => setForm(normalizeSiteSettings(site)))
      .catch((error) => toast.error(errorMessage(error)))
      .finally(() => setLoading(false));

  }, []);
  const field = <K extends keyof SiteSettings>(
    key: K,
    value: SiteSettings[K],
  ) => setForm((current) => ({ ...current, [key]: value }));
  const save = async () => {
    setSaving(true);
    try {
      const sitePayload: Record<string, unknown> = { ...form, announcement: "" };
      [
        "qq_relay_client_id",
        "qq_relay_client_secret",
        "qq_relay_client_secret_configured",
        "qq_relay_login_url",
        "qq_relay_application_status",
        "qq_relay_installation_id",
        "qq_relay_verification_content",
        "qq_relay_verification_content_configured",
        "qq_relay_verification_expires_at",
      ].forEach((key) => delete sitePayload[key]);
      setForm(
        await apiRequest<SiteSettings>({
          method: "PATCH",
          url: "/admin/settings/site",
          data: sitePayload,
        }),
      );
      toast.success("网站信息已保存");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSaving(false);
    }
  };
  if (loading)
    return (
      <div className="flex min-h-60 items-center justify-center">
        <Spinner label="正在加载网站设置" />
      </div>
    );

  const saveSiteButton = (label: string) => (
    <Button
      color="primary"
      className="tf-soft-button"
      startContent={<LuSave />}
      isLoading={saving}
      onPress={() => void save()}
    >
      {label}
    </Button>
  );

  return (
    <div className="flex flex-col gap-5">
      <Card className="overflow-hidden rounded-[28px] border border-primary/15 bg-gradient-to-r from-primary/10 via-background to-secondary/10 shadow-none">
        <CardBody className="flex-row items-center gap-4 p-5 md:p-6">
          <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-primary text-2xl text-white shadow-lg shadow-primary/20">
            <LuSettings2 />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="text-lg font-semibold">网站设置</h2>
            <p className="mt-1 text-sm text-default-500">基础信息、访问策略和外部服务按模块独立配置，保存后立即生效。</p>
          </div>
          <div className="hidden max-w-sm items-center gap-2 rounded-2xl border border-success/15 bg-success/5 px-4 py-3 text-xs text-default-500 lg:flex">
            <LuShieldCheck className="shrink-0 text-lg text-success" />
            敏感密钥加密保存，管理接口不会回显原文
          </div>
        </CardBody>
      </Card>

      <Tabs
        aria-label="网站设置分类"
        variant="underlined"
        classNames={{
          base: "w-full",
          tabList: "w-full justify-start gap-2 overflow-x-auto rounded-2xl border border-default-200 bg-content1 px-2",
          cursor: "bg-primary",
          tab: "h-12 px-4",
          panel: "px-0 pt-5",
        }}
      >
        <Tab key="site" title={<span className="flex items-center gap-2"><LuGlobe />网站信息</span>}>
          <div className="grid gap-5 xl:grid-cols-[1.25fr_0.75fr]">
            <Card className="tf-glass-card rounded-[26px]">
              <CardHeader className="flex-col items-start gap-1 px-6 pt-6">
                <h3 className="font-semibold">网站信息填写</h3>
                <p className="text-xs text-default-500">用于首页、登录页面、浏览器标题和邮件模板</p>
              </CardHeader>
              <CardBody className="gap-4 px-6 pb-6">
                <div className="grid gap-4 sm:grid-cols-2">
                  <Input label="网站名称" value={form.name} onValueChange={(value) => field("name", value)} />
                  <Input label="浏览器标题" value={form.title} onValueChange={(value) => field("title", value)} />
                </div>
                <Textarea label="网站描述" value={form.description} onValueChange={(value) => field("description", value)} />
                <div className="grid gap-4 sm:grid-cols-2">
                  <Input label="网站地址" type="url" placeholder="https://example.com" value={form.base_url} onValueChange={(value) => field("base_url", value)} />
                  <Input label="Logo 地址" type="url" value={form.logo_url} onValueChange={(value) => field("logo_url", value)} />
                  <Input className="sm:col-span-2" label="首页背景 URL" type="url" placeholder="https://example.com/background.jpg" description="支持图片或可直接播放的视频文件 URL，留空使用默认背景" value={form.home_background_url} onValueChange={(value) => field("home_background_url", value)} />
                  <Select label="首页背景类型" selectedKeys={[form.home_background_type]} onSelectionChange={(keys) => field("home_background_type", String(Array.from(keys)[0] || "auto") as "auto" | "image" | "video")}>
                    <SelectItem key="auto" description="根据 URL 文件扩展名识别">自动识别</SelectItem>
                    <SelectItem key="image">背景图片</SelectItem>
                    <SelectItem key="video">背景视频</SelectItem>
                  </Select>
                  <Input label="联系邮箱" type="email" value={form.contact_email} onValueChange={(value) => field("contact_email", value)} />
                  <Input label="ICP备案号" value={form.icp_number} onValueChange={(value) => field("icp_number", value)} />
                </div>
              </CardBody>
            </Card>

            <Card className="tf-glass-card rounded-[26px]">
              <CardHeader className="gap-3 px-6 pt-6">
                <div className="grid h-10 w-10 place-items-center rounded-2xl bg-warning/10 text-xl text-warning"><LuMegaphone /></div>
                <div>
                  <h3 className="font-semibold">公告内容</h3>
                  <p className="text-xs text-default-500">首页访客与登录用户分别展示</p>
                </div>
              </CardHeader>
              <CardBody className="gap-4 px-6 pb-6">
                <Textarea
                  label="首页公告"
                  description="展示在官网首页主视觉区域"
                  minRows={4}
                  value={form.home_announcement}
                  onValueChange={(value) => field("home_announcement", value)}
                />
                <Textarea
                  label="后台公告"
                  description="展示在用户登录后的控制台"
                  minRows={4}
                  value={form.dashboard_announcement}
                  onValueChange={(value) => field("dashboard_announcement", value)}
                />
              </CardBody>
            </Card>
            <div className="flex justify-end xl:col-span-2">{saveSiteButton("保存网站信息")}</div>
          </div>
        </Tab>

        <Tab key="access" title={<span className="flex items-center gap-2"><LuShieldCheck />访问策略</span>}>
          <Card className="tf-glass-card max-w-4xl rounded-[26px]">
            <CardHeader className="flex-col items-start gap-1 px-6 pt-6">
              <h3 className="font-semibold">注册与安全策略</h3>
              <p className="text-xs text-default-500">统一控制维护状态、注册入口和人机验证</p>
            </CardHeader>
            <CardBody className="gap-3 px-6 pb-6">
              {[
                ["维护模式", "向前端公开维护状态", "maintenance_mode", "warning"],
                ["开放注册", "允许用户通过邮箱创建账号", "registration_enabled", "primary"],
                ["登录人机验证", "用户名密码登录前必须完成验证", "login_challenge_enabled", "primary"],
                ["注册人机验证", "新用户注册前必须完成验证", "registration_challenge_enabled", "primary"],
                ["注册邮箱验证", "注册时向邮箱发送验证码确认（需先启用邮件服务）", "registration_email_verification", "primary"],
              ].map(([label, description, key, color]) => (
                <div key={key} className="flex items-center justify-between gap-4 rounded-2xl bg-default-100/70 px-4 py-3.5">
                  <div><p className="text-sm font-medium">{label}</p><p className="mt-0.5 text-xs text-default-400">{description}</p></div>
                  <Switch
                    color={color as "warning" | "primary"}
                    isSelected={Boolean(form[key as keyof SiteSettings])}
                    onValueChange={(value) => field(key as keyof SiteSettings, value as never)}
                  />
                </div>
              ))}
              <div className="flex justify-end pt-2">{saveSiteButton("保存访问策略")}</div>
            </CardBody>
          </Card>
        </Tab>

      </Tabs>
    </div>
  );
}
