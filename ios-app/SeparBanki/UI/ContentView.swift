import SwiftUI

struct ContentView: View {
    @Binding var darkMode: Bool

    @State private var mode = 0
    @State private var sender = "09381249011"
    @State private var smsText = "اخطار فوری قوه قضاییه: ابلاغیه ثنا ظرف ۲ ساعت در لینک https://adliran-sana.top/view"
    @State private var urlInput = "https://shaparak-ir.xyz/payment/card"

    @State private var localResult: AnalysisResult?
    @State private var showConsentSheet = false
    @State private var cloudLoading = false
    @State private var cloudResult: CloudAnalysisResponse?
    @State private var cloudError: String?

    private var privacyPolicyUrl: URL {
        let raw = (Bundle.main.object(forInfoDictionaryKey: "SEPAR_PRIVACY_POLICY_URL") as? String)
            ?? "https://separbanki.ir/#privacy"
        return URL(string: raw) ?? URL(string: "https://separbanki.ir/#privacy")!
    }

    var body: some View {
        TabView {
            analyzerTab
                .tabItem {
                    Label("تحلیلگر", systemImage: "shield.lefthalf.filled")
                }

            smsFilterGuideTab
                .tabItem {
                    Label("فیلتر پیامک iOS", systemImage: "message.badge.filled.fill")
                }

            educationTab
                .tabItem {
                    Label("آموزش", systemImage: "book.fill")
                }

            settingsTab
                .tabItem {
                    Label("تنظیمات", systemImage: "gearshape.fill")
                }
        }
        .sheet(isPresented: $showConsentSheet) {
            consentSheet
                .environment(\.layoutDirection, .rightToLeft)
        }
    }

    private var analyzerTab: some View {
        NavigationStack {
            Form {
                Section("نوع بررسی (۱۰۰٪ محلی روی آیفون · قوانین نسخه \(RulesRepository.activeRules.version))") {
                    Picker("نوع", selection: $mode) {
                        Text("پیامک").tag(0)
                        Text("لینک / درگاه").tag(1)
                    }
                    .pickerStyle(.segmented)
                }

                if mode == 0 {
                    Section("مشخصات پیامک") {
                        TextField("شماره یا نام فرستنده", text: $sender)
                        TextEditor(text: $smsText)
                            .frame(minHeight: 110)
                        Button("تحلیل محلی پیامک") {
                            localResult = ThreatAnalyzer.analyzeSms(message: smsText, sender: sender)
                            cloudResult = nil
                            cloudError = nil
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    Section("آدرس لینک یا درگاه پرداخت") {
                        TextField("https://shaparak-ir.xyz", text: $urlInput)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                        Button("بررسی محلی لینک") {
                            localResult = ThreatAnalyzer.analyzeUrl(urlInput)
                            cloudResult = nil
                            cloudError = nil
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                if let res = localResult {
                    Section("نتیجه تحلیل محلی") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("\(res.verdict.labelFa) · امتیاز ریسک \(res.riskScore)/100")
                                .font(.headline)
                                .foregroundStyle(res.verdict == .dangerous ? .red : (res.verdict == .suspicious ? .orange : .green))
                            Text(res.headline).font(.subheadline).bold()
                            Text(res.summary).font(.footnote)
                            Text("توصیه: \(res.recommendedAction)").font(.footnote).bold()
                        }
                        .padding(.vertical, 4)

                        Button(cloudLoading ? "در حال تحلیل ابری..." : "تحلیل عمیق ابری (اختیاری و سانسورشده)") {
                            showConsentSheet = true
                        }
                        .disabled(cloudLoading)
                    }
                }

                if let err = cloudError {
                    Section("خطای تحلیل ابری") {
                        Text(err).foregroundStyle(.red).font(.footnote)
                    }
                }

                if let cloud = cloudResult {
                    Section("نتیجه تحلیل عمیق ابری (با رضایت شما)") {
                        Text("\(cloud.headline) (\(cloud.riskScore)/100)").bold()
                        Text(cloud.summary).font(.footnote)
                        Text("توصیه: \(cloud.recommendedAction)").font(.footnote)
                    }
                }
            }
            .navigationTitle("سپر بانکی")
        }
    }

    private var smsFilterGuideTab: some View {
        NavigationStack {
            List {
                Section("محدودیت صادقانه فیلتر پیامک در iOS") {
                    Text("طبق طراحی امنیتی سیستم‌عامل iOS، افزونه «فیلتر پیامک سپر بانکی» فقط پیامک‌های SMS و MMS دریافتی از فرستنده‌های ناشناس (خارج از مخاطبین) را بررسی کرده و موارد پرخطر را به پوشه Junk منتقل می‌کند.")
                        .font(.footnote)
                    Text("این افزونه به پیام‌های iMessage، مخاطبین ذخیره‌شده یا پیام‌رسان‌هایی مانند تلگرام، ایتا، واتساپ و روبیکا دسترسی ندارد؛ برای بررسی آن‌ها متن یا لینک را در تب «تحلیلگر» کپی کنید.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text("افزونه سافاری یا فیلتر شبکه (Network Extension) در این نسخه پیاده‌سازی نشده است.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("نحوه فعال‌سازی (گام‌به‌گام)") {
                    Text("۱. وارد تنظیمات آیفون (Settings) شوید.")
                    Text("۲. بخش Apps > Messages سپس Unknown & Spam را باز کنید.")
                    Text("۳. گزینه Filter Unknown Senders را روشن کرده و «فیلتر پیامک سپر بانکی» را انتخاب نمایید.")
                }

                Section("نکته کاربردی: گزارش پیامک مزاحم (Report Junk)") {
                    Text("اگر پیامک فیشینگ دریافت کردید، علاوه بر جابه‌جایی به پوشه Junk، گزینه Report Junk را در اپلیکیشن Messages لمس کنید تا پیامک حذف و به اپراتور/اپل گزارش شود.")
                        .font(.footnote)
                }

                Section("حریم خصوصی در افزونه پیامک اپل") {
                    Text("افزونه ILMessageFilterExtension سپر بانکی ۱۰۰٪ آفلاین روی آیفون اجرا می‌شود و طبق محدودیت سیستمی اپل هیچ دسترسی به اینترنت ندارد؛ متن پیامک هرگز از آیفون خارج نمی‌شود.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("فیلتر پیامک iOS")
        }
    }

    private var educationTab: some View {
        NavigationStack {
            List {
                Section("ابلاغیه جعلی ثنا") {
                    Text("قوه قضاییه هرگز از شماره شخصی (09xx) لینک با پسوند .top یا .xyz نمی‌فرستد. نشانی رسمی فقط adliran.ir است.")
                }
                Section("یارانه و سهام عدالت") {
                    Text("پیامک‌های وعده واریز فوری یا قطع یارانه همراه لینک ناشناس کلاهبرداری هستند. سامانه رسمی: my.gov.ir")
                }
                Section("درگاه جعلی شاپرک") {
                    Text("تنها درگاه قانونی ایران دقیقاً به .shaparak.ir ختم می‌شود و قفل HTTPS دارد.")
                }
            }
            .navigationTitle("آموزش ضد فیشینگ")
        }
    }

    private var settingsTab: some View {
        NavigationStack {
            Form {
                Toggle("حالت شب (Dark Mode)", isOn: $darkMode)
                Section("درباره حریم خصوصی و وضعیت نسخه") {
                    Text("این نسخه آزمایشی (منتشرنشده در App Store) است. تحلیل محلی و فیلتر پیامک ۱۰۰٪ روی آیفون انجام می‌شوند. تحلیل ابری اختیاری است و پیش از ارسال، اطلاعات شخصی روی دستگاه سانسور شده و پس از پردازش در Gemini API روی سرور سپر بانکی ذخیره نمی‌شوند.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Link("مطالعه سیاست حریم خصوصی سپر بانکی", destination: privacyPolicyUrl)
                }
            }
            .navigationTitle("تنظیمات")
        }
    }

    private var consentSheet: some View {
        let redacted = PiiRedactor.redact(text: smsText, sender: sender)
        return NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                Text("تأیید ارسال به تحلیل عمیق ابری")
                    .font(.headline)
                Text("پیش از ارسال به سرور، شماره کارت، شبا، تلفن، کد ملی، رمز پویا، مبالغ و نام‌های قابل تشخیص روی آیفون شما حذف می‌شوند و لینک‌ها سالم می‌مانند. متن سانسورشده در سرور ذخیره نمی‌شود.")
                    .font(.footnote)

                if mode == 0 {
                    GroupBox("متن دقیق سانسورشده (\(redacted.totalRedactions) مورد حذف شد)") {
                        Text(redacted.redactedText)
                            .font(.caption)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                Spacer()

                HStack {
                    Button("انصراف (تحلیل محلی)") {
                        showConsentSheet = false
                    }
                    .buttonStyle(.bordered)

                    Spacer()

                    Button("تأیید و ارسال") {
                        showConsentSheet = false
                        runCloudAnalysis()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding()
            .navigationTitle("رضایت ارسال ابری")
        }
    }

    private func runCloudAnalysis() {
        cloudLoading = true
        cloudError = nil
        Task {
            do {
                let res: CloudAnalysisResponse
                if mode == 0 {
                    res = try await CloudAnalyzerClient.analyzeRedactedSms(message: smsText, sender: sender)
                } else {
                    res = try await CloudAnalyzerClient.analyzeUrl(urlInput)
                }
                await MainActor.run {
                    cloudResult = res
                    cloudLoading = false
                }
            } catch {
                await MainActor.run {
                    cloudError = error.localizedDescription
                    cloudLoading = false
                }
            }
        }
    }
}
