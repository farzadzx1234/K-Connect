import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export type Lang = "fa" | "en";

export interface Dictionary {
  appName: string;
  // Language & Theme
  langSwitch: string;
  themeLight: string;
  themeDark: string;
  themeToggleTitle: string;

  // Navigation / Tabs / Menu
  navHome: string;
  navLan: string;
  navAddressBook: string;
  navServers: string;
  navFiles: string;
  navRecordings: string;
  navChat: string;
  navSettings: string;
  menuTitle: string;
  menuClose: string;
  newTabTitle: string;
  activeSession: string;

  // Top Address Bar
  addressPlaceholder: string;
  connectBtn: string;
  connectingBtn: string;
  passwordToggleTitle: string;
  unattendedPwLabel: string;
  unattendedPwPlaceholder: string;
  lanOnlyShort: string;
  addServerShort: string;
  dismissError: string;

  // Home (This Desk)
  thisDesk: string;
  yourAddress: string;
  copyId: string;
  copied: string;
  renameDeskTitle: string;
  save: string;
  cancel: string;
  fingerprintLabel: string;
  pqcReady: string;
  pqcTooltip: string;
  unattendedAccess: string;
  unattendedEnabledHint: string;
  unattendedSetupHint: string;
  setPassword: string;
  changePassword: string;
  newPwPlaceholder: string;
  pwSavedMsg: string;
  systemActive: string;
  standardUserMode: string;
  startService: string;

  // Right card on Home (Quick Access / Server Card)
  connectionCardTitle: string;
  connectionCardDesc: string;
  directLanReady: string;
  activeRelayLabel: string;
  manageServers: string;
  openLanScan: string;
  openAddressBook: string;
  securityHint: string;
  tcpPortLabel: string;

  // Home tile tabs & grid
  tabAll: string;
  tabFavorites: string;
  tabLan: string;
  cockpitTransport: string;
  cockpitEncryption: string;
  cockpitElevation: string;
  cockpitPqcShort: string;
  cockpitStdShort: string;
  cockpitSysShort: string;
  qsServerTitle: string;
  qsServerDesc: string;
  qsServerCta: string;
  qsLanTitle: string;
  qsLanDesc: string;
  qsLanCta: string;
  qsAbTitle: string;
  qsAbDesc: string;
  qsAbCta: string;
  chipServer: string;
  chipLan: string;
  chipAddressBook: string;
  chipSettings: string;
  emptyFavoritesTitle: string;
  emptyFavoritesDesc: string;
  emptyLanTitle: string;
  emptyLanDesc: string;
  emptyAllTitle: string;
  emptyAllDesc: string;
  tileLanBadge: string;
  tileFavoriteBadge: string;
  tilePinned: string;
  tileUnverified: string;
  connectAction: string;
  wakeAction: string;
  viewAll: string;

  // Status bar
  statusReady: string;
  statusConnected: string;
  statusLanOnly: string;
  statusServerActive: string;
  statusPqc: string;

  // LAN Discovery view
  lanTitle: string;
  lanSubtitle: string;
  refresh: string;
  lanEmptyTitle: string;
  lanEmptyDesc: string;
  lanConnect: string;
  pqcVerified: string;
  directTcp: string;

  // Address Book view
  abTitle: string;
  abSubtitle: string;
  addContact: string;
  deviceId9: string;
  displayName: string;
  tagsLabel: string;
  tagsPlaceholder: string;
  wolMacLabel: string;
  pinToFavorites: string;
  saveContact: string;
  abEmptyTitle: string;
  abNoMatchTitle: string;
  abEmptyDesc: string;
  pinFavoriteAria: string;
  unpinFavoriteAria: string;
  deleteContactAria: string;

  // Servers view
  srvTitle: string;
  srvSubtitle: string;
  addManually: string;
  hideManual: string;
  importUriTitle: string;
  importUriDesc: string;
  importServerBtn: string;
  manualFormTitle: string;
  labelField: string;
  hostField: string;
  portField: string;
  modeField: string;
  modePrivate: string;
  modeOpen: string;
  spkField: string;
  spkPlaceholder: string;
  tokenField: string;
  tokenPlaceholder: string;
  saveServer: string;
  noServersTitle: string;
  noServersDesc: string;
  activeServerBadge: string;
  privateTokenBadge: string;
  openModeBadge: string;
  testConnection: string;
  testing: string;
  inviteQr: string;
  setActive: string;
  confirmRemoval: string;
  startingService: string;
  recordingFailed: string;
  remove: string;
  verifiedLabel: string;
  rejectedLabel: string;
  portError: string;

  // Settings view
  settingsTitle: string;
  settingsSubtitle: string;
  mediaSectionTitle: string;
  deskNameField: string;
  fpsField: string;
  fps15: string;
  fps30: string;
  fps60: string;
  bitrateField: string;
  shareRootField: string;
  shareRootPlaceholder: string;
  securitySectionTitle: string;
  lanToggleTitle: string;
  lanToggleDesc: string;
  privacyToggleTitle: string;
  privacyToggleDesc: string;
  tunnelToggleTitle: string;
  tunnelToggleDesc: string;
  fullDriveDefaultTitle: string;
  fullDriveDefaultDesc: string;
  serviceSectionTitle: string;
  serviceActiveBadge: string;
  serviceStopped: string;
  serviceNotInstalled: string;
  firewallSectionTitle: string;
  firewallAllowedBadge: string;
  firewallMissingBadge: string;
  firewallConfigureBtn: string;
  firewallConfiguring: string;
  firewallRulesDesc: string;
  firewallVpnWarning: string;
  firewallLanOffHint: string;
  firewallOpenSettings: string;
  saveSettings: string;
  saving: string;
  settingsSaved: string;
  appearanceSectionTitle: string;
  languageLabel: string;
  themeLabel: string;
  templateLabel: string;
  templateFloatingIsland: string;
  templateFloatingIslandDesc: string;
  templatePorcelainStudio: string;
  templatePorcelainStudioDesc: string;
  thisDeskEyebrow: string;
  yourDeskEyebrow: string;
  remoteDeskEyebrow: string;
  pasteBtn: string;
  connectToDeskCta: string;
  enterAddressShort: string;
  endToEndPqcReady: string;
  unattendedOffChip: string;
  unattendedOnChip: string;
  recentAndNearby: string;
  quickConnectTitle: string;
  inviteLinkBtn: string;
  pqcVerifiedChip: string;
  securityCodeShort: string;
  privacyScreenShort: string;
  moreToolsBtn: string;
  endSessionBtn: string;
  keyboardCapturedToast: string;
  directLanTag: string;
  offByDefaultSub: string;
  advancedPermissionsLabel: string;
  acceptAndConnectBtn: string;
  securityCodeStripLabel: string;

  // Feature placeholder
  featureSubtitle: string;
  filesTitle: string;
  filesDesc: string;
  recordingsTitle: string;
  recordingsDesc: string;
  chatTitle: string;
  chatDesc: string;
  activeSessionWith: string;
  startSessionFirst: string;
  goToDesk: string;

  // Session viewport
  sessionControlsAria: string;
  viewOnly: string;
  interactive: string;
  fullControl: string;
  audio: string;
  privacyOn: string;
  privacy: string;
  permissionsBtn: string;
  permissionsTitle: string;
  hostPermissionsHint: string;
  grantedPermissions: string;
  permMouseKeyboardLabel: string;
  permAudioLabel: string;
  permPrivacyLabel: string;
  permClipboardLabel: string;
  permFileTransferLabel: string;
  permFullDriveAccessLabel: string;
  permTcpTunnelLabel: string;
  permUpdateFailed: string;
  grabPausedNotice: string;
  grabResumeHint: string;
  rttUnitMs: string;
  fpsUnit: string;
  screenPausedByHost: string;
  filesBtn: string;
  chatBtn: string;
  boardBtn: string;
  tunnelsBtn: string;
  recordBtn: string;
  stopRecBtn: string;
  safetyNumBtn: string;
  dashboardBtn: string;
  disconnectBtn: string;
  waitingFrameTitle: string;
  waitingFrameDesc: string;
  sharingDeskTitle: string;
  sharingDeskDesc: string;
  stopSharing: string;

  // Modals
  incomingTitle: string;
  incomingSubtitle: string;
  sasLabel: string;
  choosePermissions: string;
  declineBtn: string;
  acceptBtn: string;
  permView: string;
  permViewDesc: string;
  permControl: string;
  permControlDesc: string;
  permAudio: string;
  permAudioDesc: string;
  permClipboard: string;
  permClipboardDesc: string;
  permFiles: string;
  permFilesDesc: string;
  permFullDrive: string;
  permFullDriveDesc: string;
  permPrivacy: string;
  permPrivacyDesc: string;
  permTunnel: string;
  permTunnelDesc: string;

  tofuTitle: string;
  tofuSubtitle: string;
  tofuBody: string;
  tofuPrevFp: string;
  tofuNewFp: string;
  tofuTrustBtn: string;
  tofuDisconnectBtn: string;

  sasTitle: string;
  sasBody: string;
  sasPinned: string;
  sasMarkTrusted: string;
  doneBtn: string;

  qrTitlePrefix: string;
  qrDesc: string;
  copyUri: string;
  copiedUri: string;
  closeBtn: string;
}

const FA: Dictionary = {
  appName: "کی‌کانکت",
  langSwitch: "انگلیسی",
  themeLight: "روشن",
  themeDark: "تیره",
  themeToggleTitle: "تغییر پوسته روشن/تیره",

  navHome: "صفحه اصلی",
  navLan: "شبکه محلی",
  navAddressBook: "دفترچه آدرس",
  navServers: "سرورها",
  navFiles: "انتقال فایل",
  navRecordings: "ضبط‌شده‌ها",
  navChat: "تاریخچه چت",
  navSettings: "تنظیمات",
  menuTitle: "منو",
  menuClose: "بستن منو",
  newTabTitle: "اتصال جدید",
  activeSession: "نشست فعال",

  addressPlaceholder: "آدرس یا شناسه مقصد",
  connectBtn: "اتصال",
  connectingBtn: "در حال اتصال…",
  passwordToggleTitle: "ورود با رمز بدون حضور کاربر",
  unattendedPwLabel: "رمز دسترسی بدون حضور (اختیاری)",
  unattendedPwPlaceholder: "برای درخواست تایید تعاملی خالی بگذارید",
  lanOnlyShort: "فقط شبکه محلی",
  addServerShort: "افزودن سرور",
  dismissError: "بستن خطا",

  thisDesk: "میز کار شما",
  yourAddress: "آدرس کی‌کانکت شما",
  copyId: "کپی",
  copied: "کپی شد",
  renameDeskTitle: "تغییر نام این دستگاه",
  save: "ذخیره",
  cancel: "انصراف",
  fingerprintLabel: "اثر انگشت",
  pqcReady: "امنیت پسا-کوانتومی فعال",
  pqcTooltip: "رمزنگاری ترکیبی X25519+ML-KEM-768 / Ed25519+ML-DSA-65",
  unattendedAccess: "دسترسی بدون حضور",
  unattendedEnabledHint: "امکان اتصال با رمز عبور تاییدشده بدون تایید دستی",
  unattendedSetupHint: "تنظیم رمز Argon2id برای اتصال خودکار در زمان عدم حضور",
  setPassword: "تنظیم رمز",
  changePassword: "تغییر رمز",
  newPwPlaceholder: "حداقل ۸ کاراکتر",
  pwSavedMsg: "رمز دسترسی با موفقیت و به‌صورت امن ذخیره شد.",
  systemActive: "سرویس سطح بالای ویندوز فعال است",
  standardUserMode: "حالت کاربر عادی",
  startService: "راه‌اندازی سرویس",

  connectionCardTitle: "سرور و ارتباط",
  connectionCardDesc:
    "ارتباط مستقیم در شبکه محلی بدون نیاز به سرور فعال است. برای اتصال از اینترنت، سرور اختصاصی خود را اضافه کنید.",
  directLanReady: "اتصال مستقیم شبکه محلی آماده است",
  activeRelayLabel: "سرور فعال",
  manageServers: "مدیریت سرورها",
  openLanScan: "اسکن شبکه محلی",
  openAddressBook: "دفترچه آدرس",
  securityHint: "رله بدون دانش · کلیدها فقط نزد شماست",
  tcpPortLabel: "پورت مستقیم",

  tabAll: "همه دستگاه‌ها",
  tabFavorites: "علاقه‌مندی‌ها",
  tabLan: "کشف‌شده در شبکه محلی",
  cockpitTransport: "مسیر ارتباطی",
  cockpitEncryption: "رمزنگاری",
  cockpitElevation: "سطح دسترسی",
  cockpitPqcShort: "پسا-کوانتومی",
  cockpitStdShort: "کاربر عادی",
  cockpitSysShort: "سرویس ویندوز",
  qsServerTitle: "اتصال اینترنتی با سرور اختصاصی",
  qsServerDesc: "لینک دعوت سرور خودتان را وارد کنید تا بدون تنظیم روتر از هر جای دنیا متصل شوید.",
  qsServerCta: "افزودن یا مدیریت سرور",
  qsLanTitle: "اتصال مستقیم شبکه محلی",
  qsLanDesc: "دستگاه‌های هم‌شبکه به‌صورت خودکار و بدون نیاز به هیچ سروری پیدا می‌شوند.",
  qsLanCta: "مشاهده دستگاه‌های محلی",
  qsAbTitle: "مدیریت و پین دستگاه‌ها",
  qsAbDesc: "سیستم‌های پرکاربرد را با اثر انگشت امن، برچسب و روشن‌کردن از راه دور ذخیره کنید.",
  qsAbCta: "باز کردن دفترچه آدرس",
  chipServer: "سرور",
  chipLan: "شبکه محلی",
  chipAddressBook: "مخاطبین",
  chipSettings: "تنظیمات",
  emptyFavoritesTitle: "هنوز مخاطب برگزیده‌ای ندارید",
  emptyFavoritesDesc: "دستگاه‌های پرکاربرد را از دفترچه آدرس ستاره‌دار کنید تا اینجا نمایش داده شوند.",
  emptyLanTitle: "دستگاهی در شبکه محلی پیدا نشد",
  emptyLanDesc: "مطمئن شوید دستگاه دیگر در همین شبکه محلی کی‌کانکت را با قابلیت کشف شبکه باز کرده است.",
  emptyAllTitle: "آماده برای اولین اتصال",
  emptyAllDesc: "شناسه ۹ رقمی مقصد را در نوار آدرس بالا وارد کنید یا دستگاه‌های هم‌شبکه را متصل کنید.",
  tileLanBadge: "شبکه محلی",
  tileFavoriteBadge: "علاقه‌مند",
  tilePinned: "پین‌شده",
  tileUnverified: "تاییدنشده",
  connectAction: "اتصال",
  wakeAction: "بیدارباش",
  viewAll: "مشاهده همه",

  statusReady: "آماده",
  statusConnected: "متصل به",
  statusLanOnly: "فقط شبکه محلی (بدون سرور)",
  statusServerActive: "سرور فعال:",
  statusPqc: "رمزنگاری سرتاسری",

  lanTitle: "کشف دستگاه‌ها در شبکه محلی",
  lanSubtitle: "دستگاه‌هایی که در همین شبکه محلی با امضای دیجیتال معتبر معرفی می‌شوند.",
  refresh: "به‌روزرسانی",
  lanEmptyTitle: "در حال جستجوی دستگاه‌های محلی…",
  lanEmptyDesc:
    "مطمئن شوید سیستم دیگر در همین شبکه کی‌کانکت را با کشف شبکه محلی فعال اجرا می‌کند. دستگاه‌ها بدون نیاز به سرور اینجا ظاهر می‌شوند.",
  lanConnect: "اتصال مستقیم",
  pqcVerified: "تاییدشده",
  directTcp: "اتصال مستقیم",

  abTitle: "دفترچه آدرس",
  abSubtitle: "دستگاه‌های ذخیره‌شده به همراه پین امنیتی، برچسب‌ها و روشن‌کردن از راه دور.",
  addContact: "افزودن مخاطب",
  deviceId9: "شناسه ۹ رقمی دستگاه",
  displayName: "نام نمایشی",
  tagsLabel: "برچسب‌ها (با ویرگول جدا کنید)",
  tagsPlaceholder: "دفتر، سرور، تولید",
  wolMacLabel: "نشانی سخت‌افزاری برای روشن‌کردن از راه دور (اختیاری)",
  pinToFavorites: "افزودن به علاقه‌مندی‌ها",
  saveContact: "ذخیره مخاطب",
  abEmptyTitle: "هنوز مخاطبی ذخیره نشده است",
  abNoMatchTitle: "مخاطبی با این فیلتر یافت نشد",
  abEmptyDesc:
    "پس از اولین اتصال تاییدشده، دستگاه‌ها خودکار اینجا پین می‌شوند. همچنین می‌توانید دستی اضافه کنید.",
  pinFavoriteAria: "افزودن به علاقه‌مندی",
  unpinFavoriteAria: "حذف از علاقه‌مندی",
  deleteContactAria: "حذف مخاطب",

  srvTitle: "سرورهای اختصاصی",
  srvSubtitle: "سرورهای رله و سیگنالینگ رمزنگاری‌شده بدون دانش و تاییدشده با کلید عمومی.",
  addManually: "افزودن دستی",
  hideManual: "بستن فرم دستی",
  importUriTitle: "وارد کردن لینک دعوت",
  importUriDesc: "لینک دعوت خروجی سرور اختصاصی خودتان را اینجا بچسبانید.",
  importServerBtn: "افزودن سرور",
  manualFormTitle: "افزودن دستی سرور",
  labelField: "عنوان سرور",
  hostField: "دامنه یا آدرس اینترنتی",
  portField: "پورت ارتباط امن",
  modeField: "حالت دسترسی",
  modePrivate: "خصوصی (نیازمند توکن دسترسی)",
  modeOpen: "رله باز",
  spkField: "شناسه کلید عمومی سرور (۳۲ بایت)",
  spkPlaceholder: "کلید ۴۳ کاراکتری سرور",
  tokenField: "توکن دسترسی (ذخیره امن در ویندوز)",
  tokenPlaceholder: "توکن سرور",
  saveServer: "ذخیره سرور",
  noServersTitle: "هیچ سرور اختصاصی تنظیم نشده است",
  noServersDesc:
    "کی‌کانکت به‌صورت پیش‌فرض به هیچ سرور خارجی متصل نمی‌شود. در شبکه محلی بلافاصله کار می‌کند یا برای اینترنت لینک سرور خودتان را بالا وارد کنید.",
  activeServerBadge: "سرور فعال",
  privateTokenBadge: "خصوصی (توکن)",
  openModeBadge: "باز",
  testConnection: "آزمایش اتصال",
  testing: "در حال آزمایش…",
  inviteQr: "کد دعوت تصویری",
  setActive: "فعال‌سازی",
  confirmRemoval: "حذف شود؟",
  startingService: "در حال راه‌اندازی…",
  recordingFailed: "ضبط متوقف شد. فضای دیسک و مجوز نوشتن را بررسی کنید.",
  remove: "حذف",
  verifiedLabel: "تایید شد",
  rejectedLabel: "رد شد",
  portError: "پورت باید بین ۱ تا ۶۵۵۳۵ باشد.",

  settingsTitle: "تنظیمات",
  settingsSubtitle: "کیفیت تصویر، شبکه، امنیت، زبان، پوسته و سرویس سیستمی ویندوز.",
  appearanceSectionTitle: "زبان و ظاهر",
  languageLabel: "زبان برنامه",
  themeLabel: "پوسته رنگی",
  templateLabel: "قالب رابط کاربری",
  templateFloatingIsland: "جزیره شناور",
  templateFloatingIslandDesc: "جزیره شیشه‌ای دوقسمتی با نوار ابزار شناور در پایین",
  templatePorcelainStudio: "استودیو پرسلن",
  templatePorcelainStudioDesc: "طراحی روشن و متمرکز با نوار اتصال کپسولی و کارت‌های سریع",
  thisDeskEyebrow: "این میز کار",
  yourDeskEyebrow: "میز کار شما",
  remoteDeskEyebrow: "میز کار مقصد",
  pasteBtn: "چسباندن",
  connectToDeskCta: "اتصال به میز کار",
  enterAddressShort: "شناسه ۹ رقمی یا آدرس IP را وارد کنید…",
  endToEndPqcReady: "رمزنگاری ترکیبی پسا-کوانتومی · آماده",
  unattendedOffChip: "دسترسی بدون حضور خاموش",
  unattendedOnChip: "دسترسی بدون حضور فعال",
  recentAndNearby: "اخیر و دستگاه‌های نزدیک",
  quickConnectTitle: "اتصال سریع",
  inviteLinkBtn: "لینک دعوت",
  pqcVerifiedChip: "تایید پسا-کوانتومی",
  securityCodeShort: "کد امنیتی",
  privacyScreenShort: "پرده حریم خصوصی",
  moreToolsBtn: "بیشتر",
  endSessionBtn: "پایان",
  keyboardCapturedToast: "صفحه‌کلید در کنترل است · برای آزادسازی Ctrl+Alt+Shift+Esc را بزنید",
  directLanTag: "شبکه محلی مستقیم",
  offByDefaultSub: "به‌صورت پیش‌فرض خاموش",
  advancedPermissionsLabel: "دسترسی‌های پیشرفته",
  acceptAndConnectBtn: "پذیرش و اتصال",
  securityCodeStripLabel: "کد امنیتی",
  mediaSectionTitle: "میز کار و کیفیت تصویر",
  deskNameField: "نام نمایشی این دستگاه",
  fpsField: "نرخ فریم هدف (در ثانیه)",
  fps15: "۱۵ فریم (مصرف کم)",
  fps30: "۳۰ فریم (متعادل)",
  fps60: "۶۰ فریم (روان)",
  bitrateField: "حداکثر کیفیت جریان تصویر (کیلوبیت بر ثانیه)",
  shareRootField: "مسیر پوشه اشتراک‌گذاری فایل (اختیاری)",
  shareRootPlaceholder: "پوشه پیش‌فرض برنامه",
  securitySectionTitle: "سیاست امنیت و شبکه",
  lanToggleTitle: "کشف در شبکه محلی",
  lanToggleDesc: "معرفی این دستگاه در شبکه داخلی با امضای دیجیتال معتبر.",
  privacyToggleTitle: "فعال‌سازی پرده حریم خصوصی در اتصال بدون حضور",
  privacyToggleDesc: "سیاه‌کردن خودکار مانیتور و قفل ورودی محلی در ورود بدون حضور.",
  tunnelToggleTitle: "اجازه به آدرس‌های شبکه داخلی در تونل پورت",
  tunnelToggleDesc: "آدرس‌های داخلی سیستم و متادیتای ابری همیشه مسدود می‌مانند.",
  fullDriveDefaultTitle: "دسترسی پیش‌فرض کامل به درایوها در انتقال فایل",
  fullDriveDefaultDesc:
    "در صورت فعال‌بودن، در درخواست‌های ورودی گزینه مرور همه درایوها (مانند \u2066C:\\\u2069 و \u2066D:\\\u2069) به‌طور پیش‌فرض روشن پیشنهاد می‌شود؛ برای امنیت بیشتر خاموش نگه دارید.",
  serviceSectionTitle: "سرویس سطح بالای ویندوز",
  serviceActiveBadge: "سرویس فعال",
  serviceStopped: "متوقف",
  serviceNotInstalled: "نصب نشده",
  firewallSectionTitle: "فایروال ویندوز و ارتباط مستقیم",
  firewallAllowedBadge: "پورت‌ها باز است",
  firewallMissingBadge: "نیازمند تنظیم فایروال",
  firewallConfigureBtn: "تنظیم خودکار فایروال",
  firewallConfiguring: "در حال اعمال…",
  firewallRulesDesc: "اجازه ورود روی شبکه محلی برای اتصال مستقیم و کشف خودکار دستگاه‌ها.",
  firewallVpnWarning: "فیلترشکن یا شبکه مجازی فعال است؛ برای کارکرد شبکه محلی گزینه اجازه به ترافیک داخلی را در آن روشن کنید.",
  firewallLanOffHint: "کشف در شبکه محلی در تنظیمات خاموش است.",
  firewallOpenSettings: "باز کردن تنظیمات",
  saveSettings: "ذخیره تنظیمات",
  saving: "در حال ذخیره…",
  settingsSaved: "تنظیمات ذخیره شد.",

  featureSubtitle: "ابزارهای بهره‌وری رمزنگاری‌شده سرتاسری",
  filesTitle: "انتقال فایل",
  filesDesc: "انتقال تکه‌ای قابل ازسرگیری و تاییدشده در نشست‌های فعال اینجا نمایش داده می‌شود.",
  recordingsTitle: "ضبط نشست‌ها",
  recordingsDesc: "ویدیوهای ضبط‌شده محلی روی دیسک شما اینجا نمایش داده می‌شوند.",
  chatTitle: "تاریخچه گفتگو",
  chatDesc: "پیام‌های رمزنگاری‌شده سرتاسری اینجا نمایش داده می‌شوند.",
  activeSessionWith: "نشست فعال با",
  startSessionFirst: "یک نشست راه‌دور شروع کنید",
  goToDesk: "بازگشت به خانه",

  sessionControlsAria: "ابزارهای کنترل نشست",
  viewOnly: "فقط مشاهده",
  interactive: "تعاملی",
  fullControl: "کنترل کامل",
  audio: "صدا",
  privacyOn: "پرده حریم خصوصی روشن",
  privacy: "حریم خصوصی",
  permissionsBtn: "مجوزها",
  permissionsTitle: "مدیریت مجوزهای نشست",
  hostPermissionsHint: "تغییرات به‌صورت آنی برای کنترل‌کننده اعمال می‌شود.",
  grantedPermissions: "دسترسی‌های فعال",
  permMouseKeyboardLabel: "کنترل موس و کیبورد",
  permAudioLabel: "صدا",
  permPrivacyLabel: "پرده حریم خصوصی",
  permClipboardLabel: "کلیپ‌بورد",
  permFileTransferLabel: "انتقال فایل",
  permFullDriveAccessLabel: "دسترسی کامل درایوها",
  permTcpTunnelLabel: "تونل شبکه",
  permUpdateFailed: "اعمال تغییر مجوز انجام نشد",
  grabPausedNotice: "کلیدها آزاد شد (Ctrl+Alt+Shift+Esc)",
  grabResumeHint: "برای کنترل مجدد کلیک کنید",
  rttUnitMs: "م‌ث",
  fpsUnit: "فریم",
  screenPausedByHost: "مشاهده صفحه توسط میزبان محدود شده است",
  filesBtn: "فایل‌ها",
  chatBtn: "گفتگو",
  boardBtn: "تخته سفید",
  tunnelsBtn: "تونل‌ها",
  recordBtn: "ضبط",
  stopRecBtn: "توقف",
  safetyNumBtn: "کد امنیت",
  dashboardBtn: "خانه",
  disconnectBtn: "قطع اتصال",
  waitingFrameTitle: "در انتظار دریافت تصویر…",
  waitingFrameDesc: "اتصال امن برقرار شد. در حال دریافت اولین فریم از",
  sharingDeskTitle: "این میز کار در حال اشتراک‌گذاری است",
  sharingDeskDesc: "از کلیدهای زیر می‌توانید مجوزهای کنترل‌کننده را لحظه‌ای مدیریت کنید یا اتصال را قطع کنید.",
  stopSharing: "توقف اشتراک‌گذاری",

  incomingTitle: "درخواست اتصال راه‌دور",
  incomingSubtitle: "دستگاه",
  sasLabel: "کد امنیت",
  choosePermissions: "دسترسی‌های مجاز در این نشست را انتخاب کنید:",
  declineBtn: "رد کردن",
  acceptBtn: "تایید و برقراری اتصال",
  permView: "مشاهده صفحه نمایش",
  permViewDesc: "پخش زنده تصویر مانیتورهای شما.",
  permControl: "کنترل ماوس و کیبورد",
  permControlDesc: "جابه‌جایی نشانگر، کلیک و تایپ روی سیستم شما.",
  permAudio: "شنیدن صدای سیستم",
  permAudioDesc: "انتقال صدای در حال پخش از این کامپیوتر.",
  permClipboard: "همگام‌سازی کلیپ‌بورد",
  permClipboardDesc: "کپی و پیست متن یا تصویر بین دو دستگاه.",
  permFiles: "انتقال فایل",
  permFilesDesc: "مرور و ارسال فایل درون پوشه اشتراکی تعیین‌شده.",
  permFullDrive: "دسترسی کامل درایوها",
  permFullDriveDesc: "اجازه مرور همه درایوهای سیستم در انتقال فایل (پیش‌فرض خاموش).",
  permPrivacy: "پرده حریم خصوصی",
  permPrivacyDesc: "اجازه سیاه‌کردن مانیتور فیزیکی و قفل ورودی محلی.",
  permTunnel: "تونل شبکه",
  permTunnelDesc: "عبور دادن اتصالات شبکه از این سیستم (پیش‌فرض غیرفعال).",

  tofuTitle: "هشدار امنیتی: کلید هویت دستگاه تغییر کرده است",
  tofuSubtitle: "اتصال به صورت خودکار برای دستگاه مسدود شد:",
  tofuBody:
    "کلید رمزنگاری هویتی ارائه‌شده با اثر انگشت ذخیره‌شده در دفترچه آدرس هم‌خوانی ندارد. ممکن است برنامه دوباره نصب شده باشد یا حمله واسط در جریان باشد.",
  tofuPrevFp: "اثر انگشت پین‌شده قبلی",
  tofuNewFp: "اثر انگشت جدید مشاهده‌شده",
  tofuTrustBtn: "اعتماد به کلید جدید و ادامه",
  tofuDisconnectBtn: "قطع اتصال (توصیه‌شده)",

  sasTitle: "تایید کد امنیت",
  sasBody:
    "این ۳۰ رقم را از یک کانال مطمئن جداگانه مقایسه کنید. یکسان بودن آن‌ها امنیت کامل رمزنگاری پسا-کوانتومی سرتاسری را بدون دید سرور تضمین می‌کند.",
  sasPinned: "در دفترچه آدرس پین شده است",
  sasMarkTrusted: "اعتماد و پین کردن دستگاه",
  doneBtn: "تایید",

  qrTitlePrefix: "کد دعوت سرور —",
  qrDesc: "این QR کد را اسکن کنید یا لینک kconnect:// را با دستگاه دیگر به اشتراک بگذارید.",
  copyUri: "کپی لینک دعوت",
  copiedUri: "لینک کپی شد",
  closeBtn: "بستن",
};

const EN: Dictionary = {
  appName: "K-Connect",
  langSwitch: "فارسی",
  themeLight: "Light",
  themeDark: "Dark",
  themeToggleTitle: "Toggle light/dark theme",

  navHome: "Home",
  navLan: "LAN Discovery",
  navAddressBook: "Address Book",
  navServers: "Servers",
  navFiles: "File Transfers",
  navRecordings: "Recordings",
  navChat: "Chat History",
  navSettings: "Settings",
  menuTitle: "Menu",
  menuClose: "Close menu",
  newTabTitle: "New connection",
  activeSession: "Active Session",

  addressPlaceholder: "Enter Remote Address (e.g. 123 456 789 or id@192.168.1.50)",
  connectBtn: "Connect",
  connectingBtn: "Connecting…",
  passwordToggleTitle: "Use unattended password",
  unattendedPwLabel: "Unattended Password (Optional)",
  unattendedPwPlaceholder: "Leave blank for interactive approval prompt",
  lanOnlyShort: "LAN Only",
  addServerShort: "Add Server",
  dismissError: "Dismiss error",

  thisDesk: "This Desk",
  yourAddress: "Your K-Connect Address",
  copyId: "Copy",
  copied: "Copied",
  renameDeskTitle: "Rename this desk",
  save: "Save",
  cancel: "Cancel",
  fingerprintLabel: "Fingerprint",
  pqcReady: "PQC Identity Ready",
  pqcTooltip: "Hybrid encryption: X25519+ML-KEM-768 / Ed25519+ML-DSA-65",
  unattendedAccess: "Unattended Access",
  unattendedEnabledHint: "Allow trusted password login when away",
  unattendedSetupHint: "Set an Argon2id password for unattended login",
  setPassword: "Set Password",
  changePassword: "Change Password",
  newPwPlaceholder: "Minimum 8 characters",
  pwSavedMsg: "Unattended password hashed with Argon2id and saved to Windows DPAPI.",
  systemActive: "SYSTEM Service Active (UAC)",
  standardUserMode: "Standard User Mode",
  startService: "Start Service",

  connectionCardTitle: "Server & Relay",
  connectionCardDesc:
    "Direct LAN connections work with zero server setup. Add your own self-hosted server for internet connections.",
  directLanReady: "Direct LAN mode ready",
  activeRelayLabel: "Active Server",
  manageServers: "Manage Servers",
  openLanScan: "LAN Discovery",
  openAddressBook: "Address Book",
  securityHint: "Zero-knowledge blind relay · keys stay on your devices",
  tcpPortLabel: "Direct Port",

  tabAll: "All Desks",
  tabFavorites: "Favorites",
  tabLan: "Discovered",
  cockpitTransport: "Transport",
  cockpitEncryption: "Encryption",
  cockpitElevation: "Elevation",
  cockpitPqcShort: "Hybrid PQC",
  cockpitStdShort: "Standard",
  cockpitSysShort: "SYSTEM (UAC)",
  qsServerTitle: "Connect via Self-Hosted Server",
  qsServerDesc: "Import your kconnect:// invite link to connect over the internet with zero router setup.",
  qsServerCta: "Manage Servers",
  qsLanTitle: "Direct Local Network",
  qsLanDesc: "Peers on your subnet are discovered automatically on UDP 7444 with zero server needed.",
  qsLanCta: "Scan LAN Peers",
  qsAbTitle: "Pin Trusted Desks",
  qsAbDesc: "Save frequent machines with TOFU fingerprint pins, tags, and Wake-on-LAN MACs.",
  qsAbCta: "Open Address Book",
  chipServer: "Server Relay",
  chipLan: "LAN Discovery",
  chipAddressBook: "Address Book",
  chipSettings: "Quality & Settings",
  emptyFavoritesTitle: "No favorite desks yet",
  emptyFavoritesDesc: "Star desks in your Address Book to pin them here for one-click access.",
  emptyLanTitle: "No nearby LAN desks found",
  emptyLanDesc: "Ensure another machine on the same subnet is running K-Connect with LAN Discovery enabled.",
  emptyAllTitle: "Ready for your first connection",
  emptyAllDesc: "Enter a 9-digit remote address in the bar above, or select a discovered desk.",
  tileLanBadge: "LAN",
  tileFavoriteBadge: "Favorite",
  tilePinned: "Pinned",
  tileUnverified: "Unverified",
  connectAction: "Connect",
  wakeAction: "Wake",
  viewAll: "View All",

  statusReady: "Ready",
  statusConnected: "Connected to",
  statusLanOnly: "LAN Only (No Server)",
  statusServerActive: "Active server:",
  statusPqc: "E2EE · PQC",

  lanTitle: "LAN Discovery",
  lanSubtitle: "Peers broadcasting signed Ed25519 + ML-DSA-65 beacons on UDP port 7444.",
  refresh: "Refresh",
  lanEmptyTitle: "Listening for local K-Connect peers…",
  lanEmptyDesc:
    "Ensure another machine on the same subnet is running K-Connect with LAN Discovery enabled. Signed beacons appear automatically without any central server.",
  lanConnect: "LAN Connect",
  pqcVerified: "PQC Verified",
  directTcp: "Direct TCP",

  abTitle: "Address Book",
  abSubtitle: "Saved desks with TOFU fingerprint pins, tags, and Wake-on-LAN MAC addresses.",
  addContact: "Add Contact",
  deviceId9: "9-Digit Device ID",
  displayName: "Display Name",
  tagsLabel: "Tags (comma separated)",
  tagsPlaceholder: "office, production",
  wolMacLabel: "Wake-on-LAN MAC (Optional)",
  pinToFavorites: "Pin to Favorites",
  saveContact: "Save Contact",
  abEmptyTitle: "No Saved Contacts Yet",
  abNoMatchTitle: "No Contacts Match Filter",
  abEmptyDesc:
    "Peers are automatically pinned here after your first verified Hybrid PQC session, or you can add contacts manually above.",
  pinFavoriteAria: "Pin favorite",
  unpinFavoriteAria: "Unpin favorite",
  deleteContactAria: "Delete contact",

  srvTitle: "Self-Hosted Servers",
  srvSubtitle: "Zero-knowledge PQ-TLS signaling & blind relay servers pinned by SPK hash.",
  addManually: "Add Manually",
  hideManual: "Hide Manual Form",
  importUriTitle: "Import Invite URI",
  importUriDesc: "Paste a kconnect://host:7443?spk=... URI generated by kconnect-server invite.",
  importServerBtn: "Import Server",
  manualFormTitle: "Add Server Manually",
  labelField: "Label",
  hostField: "Host or IP",
  portField: "PQ-TLS Port",
  modeField: "Access Mode",
  modePrivate: "Private (Access Token Required)",
  modeOpen: "Open Relay",
  spkField: "Pinned Server Public Key Hash (SPK Base64URL, 32 bytes)",
  spkPlaceholder: "43-character base64url BLAKE3(SPKI_DER)",
  tokenField: "Access Token (Stored Encrypted via Windows DPAPI)",
  tokenPlaceholder: "Server access token",
  saveServer: "Save Server",
  noServersTitle: "No Self-Hosted Servers Configured",
  noServersDesc:
    "K-Connect never connects to a third-party server by default. Use LAN Direct Mode immediately or import your own kconnect:// server URI above.",
  activeServerBadge: "Active Server",
  privateTokenBadge: "Private Token",
  openModeBadge: "Open Mode",
  testConnection: "Test Connection",
  testing: "Testing…",
  inviteQr: "Invite QR",
  setActive: "Set Active",
  confirmRemoval: "Confirm removal?",
  startingService: "Starting…",
  recordingFailed: "Recording stopped. Check disk space and write permissions.",
  remove: "Remove",
  verifiedLabel: "Verified",
  rejectedLabel: "Rejected",
  portError: "Port must be between 1 and 65535.",

  settingsTitle: "Settings",
  settingsSubtitle: "Video encoding, discovery, security defaults, language, theme, and Windows SYSTEM service.",
  appearanceSectionTitle: "Language & Appearance",
  languageLabel: "Interface Language",
  themeLabel: "Color Theme",
  templateLabel: "UI Template",
  templateFloatingIsland: "Floating Island",
  templateFloatingIslandDesc: "Split Liquid Glass hero island with floating bottom quick dock",
  templatePorcelainStudio: "Porcelain Studio",
  templatePorcelainStudioDesc: "Centered clean studio canvas with pill connect bar and quick cards",
  thisDeskEyebrow: "THIS DESK",
  yourDeskEyebrow: "YOUR DESK",
  remoteDeskEyebrow: "REMOTE DESK",
  pasteBtn: "Paste",
  connectToDeskCta: "Connect to Desk",
  enterAddressShort: "Enter 9-digit address or IP...",
  endToEndPqcReady: "End-to-End Hybrid PQC · Ready",
  unattendedOffChip: "Unattended Off",
  unattendedOnChip: "Unattended Ready",
  recentAndNearby: "Recent & Nearby",
  quickConnectTitle: "Quick Connect",
  inviteLinkBtn: "Invite Link",
  pqcVerifiedChip: "PQC Verified",
  securityCodeShort: "Security Code",
  privacyScreenShort: "Privacy Screen",
  moreToolsBtn: "More",
  endSessionBtn: "End",
  keyboardCapturedToast: "Keyboard captured · Press Ctrl+Alt+Shift+Esc to release",
  directLanTag: "Direct LAN",
  offByDefaultSub: "Off by default",
  advancedPermissionsLabel: "Advanced Permissions",
  acceptAndConnectBtn: "Accept & Connect",
  securityCodeStripLabel: "Security Code",
  mediaSectionTitle: "Desk & Media Quality",
  deskNameField: "Desk Display Name",
  fpsField: "Target Frame Rate (FPS)",
  fps15: "15 fps (Low Bandwidth)",
  fps30: "30 fps (Balanced)",
  fps60: "60 fps (Fluid)",
  bitrateField: "Max H.264 Bitrate (kbps)",
  shareRootField: "Shared Files Root Directory (Optional)",
  shareRootPlaceholder: "Default app data shared_files folder",
  securitySectionTitle: "Security & Network Policy",
  lanToggleTitle: "LAN Discovery (Signed UDP 7444 Beacons)",
  lanToggleDesc: "Announce this desk on the local subnet with Ed25519 + ML-DSA-65 signatures.",
  privacyToggleTitle: "Enable Privacy Curtain on Unattended Sessions",
  privacyToggleDesc: "Automatically black out physical screens and block local input during unattended login.",
  tunnelToggleTitle: "Allow Private RFC1918 Targets in TCP Tunneling",
  tunnelToggleDesc: "Loopback (127.0.0.1) and cloud metadata (169.254.169.254) remain strictly blocked.",
  fullDriveDefaultTitle: "Default Full Drive Access in File Transfer",
  fullDriveDefaultDesc:
    "Pre-select full drive browsing (e.g. C:\\, D:\\) on incoming sessions. Keep off for strict Shared Folder sandboxing.",
  serviceSectionTitle: "Windows SYSTEM Elevation Service",
  serviceActiveBadge: "SYSTEM Active",
  serviceStopped: "Stopped",
  serviceNotInstalled: "Not Installed",
  firewallSectionTitle: "Windows Firewall & LAN Direct",
  firewallAllowedBadge: "Ports Allowed",
  firewallMissingBadge: "Rules Missing",
  firewallConfigureBtn: "Auto-Configure Firewall",
  firewallConfiguring: "Applying…",
  firewallRulesDesc: "Allow inbound LAN traffic for direct peer connections and local discovery.",
  firewallVpnWarning: "VPN adapter detected; enable 'Allow LAN traffic' inside your VPN app for direct local connections.",
  firewallLanOffHint: "LAN Discovery is currently disabled in Settings.",
  firewallOpenSettings: "Open Settings",
  saveSettings: "Save Settings",
  saving: "Saving…",
  settingsSaved: "Settings saved.",

  featureSubtitle: "Channel-encrypted productivity suite",
  filesTitle: "File Transfers",
  filesDesc: "Resumable BLAKE3-verified chunked file transfers over Channel 5 appear here during active sessions.",
  recordingsTitle: "Session Recordings",
  recordingsDesc: "Local MP4 H.264 session recordings stored on your disk appear here.",
  chatTitle: "Chat History",
  chatDesc: "End-to-end encrypted Channel 6 session messages appear here.",
  activeSessionWith: "Active Session with",
  startSessionFirst: "Start a Remote Session",
  goToDesk: "Go to This Desk",

  sessionControlsAria: "Session Controls",
  viewOnly: "View-Only",
  interactive: "Interactive",
  fullControl: "Full Control",
  audio: "Audio",
  privacyOn: "Privacy On",
  privacy: "Privacy",
  permissionsBtn: "Permissions",
  permissionsTitle: "Session Permissions",
  hostPermissionsHint: "Changes apply live for the connected controller.",
  grantedPermissions: "Granted",
  permMouseKeyboardLabel: "Mouse & Keyboard",
  permAudioLabel: "Audio",
  permPrivacyLabel: "Privacy Screen",
  permClipboardLabel: "Clipboard",
  permFileTransferLabel: "File Transfer",
  permFullDriveAccessLabel: "Full Drive Access",
  permTcpTunnelLabel: "TCP Tunnel",
  permUpdateFailed: "Failed to update permission",
  grabPausedNotice: "Keyboard released (Ctrl+Alt+Shift+Esc)",
  grabResumeHint: "Click to resume",
  rttUnitMs: "ms",
  fpsUnit: "FPS",
  screenPausedByHost: "Screen viewing is disabled by the host",
  filesBtn: "Files",
  chatBtn: "Chat",
  boardBtn: "Board",
  tunnelsBtn: "Tunnels",
  recordBtn: "Record",
  stopRecBtn: "Stop Rec",
  safetyNumBtn: "Safety #",
  dashboardBtn: "Dashboard",
  disconnectBtn: "Disconnect",
  waitingFrameTitle: "Waiting for image…",
  waitingFrameDesc: "Approved. Waiting for first frame from",
  sharingDeskTitle: "Sharing This Desk",
  sharingDeskDesc: "Manage live controller permissions below or disconnect at any time.",
  stopSharing: "Stop Sharing",

  incomingTitle: "Incoming Remote Connection",
  incomingSubtitle: "Device",
  sasLabel: "Safety Number (SAS)",
  choosePermissions: "Choose what this peer can access during this session:",
  declineBtn: "Decline",
  acceptBtn: "Accept & Grant Selected",
  permView: "View your screen",
  permViewDesc: "Stream live video of your desktop monitors.",
  permControl: "Control mouse and keyboard",
  permControlDesc: "Move the cursor, click, and type on your computer.",
  permAudio: "Hear system audio",
  permAudioDesc: "Stream playback audio from this computer.",
  permClipboard: "Sync clipboard",
  permClipboardDesc: "Copy and paste text or images between both devices.",
  permFiles: "Transfer files",
  permFilesDesc: "Browse and transfer files inside your configured shared folder.",
  permFullDrive: "Full drive access",
  permFullDriveDesc: "Allow browsing all Windows drives in File Transfer (off by default).",
  permPrivacy: "Privacy Screen lockout",
  permPrivacyDesc: "Allow the remote peer to black out your physical monitor and lock local input.",
  permTunnel: "TCP port tunneling",
  permTunnelDesc: "Forward TCP connections through this computer (disabled by default for safety).",

  tofuTitle: "Security Alert: Peer Identity Key Changed",
  tofuSubtitle: "Connection blocked automatically for Device",
  tofuBody:
    "The cryptographic identity key (Ed25519 + ML-DSA-65) presented does not match the fingerprint previously pinned in your Address Book. This could mean a reinstall or a MITM attack.",
  tofuPrevFp: "Previously Pinned Fingerprint",
  tofuNewFp: "New Observed Fingerprint",
  tofuTrustBtn: "Trust New Key & Continue",
  tofuDisconnectBtn: "Disconnect (Recommended)",

  sasTitle: "Verify Safety Number",
  sasBody:
    "Compare these 30 digits over a separate trusted channel. Identical numbers guarantee end-to-end Hybrid PQC security (X25519 + ML-KEM-768) with zero relay visibility.",
  sasPinned: "Pinned in Address Book",
  sasMarkTrusted: "Mark Peer Trusted",
  doneBtn: "Done",

  qrTitlePrefix: "Server Invite QR —",
  qrDesc: "Scan this QR code or share the kconnect:// URI to enroll another device with the pinned SPK hash.",
  copyUri: "Copy Invite URI",
  copiedUri: "Copied URI",
  closeBtn: "Close",
};

interface I18nContextValue {
  lang: Lang;
  dir: "rtl" | "ltr";
  t: Dictionary;
  setLang: (lang: Lang) => void;
  toggleLang: () => void;
}

const I18nContext = createContext<I18nContextValue>({
  lang: "fa",
  dir: "rtl",
  t: FA,
  setLang: () => {},
  toggleLang: () => {},
});

const STORAGE_LANG_KEY = "kconnect.lang";

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => {
    if (typeof window !== "undefined") {
      const q = new URLSearchParams(window.location.search).get("lang");
      if (q === "fa" || q === "en") return q;
      const saved = window.localStorage.getItem(STORAGE_LANG_KEY);
      if (saved === "fa" || saved === "en") return saved;
    }
    return "fa";
  });

  const dir = lang === "fa" ? "rtl" : "ltr";

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = dir;
  }, [lang, dir]);

  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    try {
      window.localStorage.setItem(STORAGE_LANG_KEY, next);
    } catch {
      // Ignore storage failures
    }
  }, []);

  const toggleLang = useCallback(() => {
    setLang(lang === "fa" ? "en" : "fa");
  }, [lang, setLang]);

  const value = useMemo<I18nContextValue>(
    () => ({ lang, dir, t: lang === "fa" ? FA : EN, setLang, toggleLang }),
    [lang, dir, setLang, toggleLang]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  return useContext(I18nContext);
}
