# QuantaShield Dashboard (لوحة الجاهزية للتشفير ما بعد الكم)

**المسؤول:** باقر فراس (Dashboard & Reports) · **المسار:** `tor/gui/quantashield/`

## شنو هذا الموديول؟
واجهة Flask مستقلة (Blueprint) تعرض نتائج الـ CBOM وتقييم المخاطر للإدارة. **تقرأ البيانات فقط** ولا تغيّر الماسحات ولا الـ scorer.

| الصفحة | الرابط | وظيفتها |
|--------|--------|---------|
| Readiness | `/quantashield/` | ملخص: عدد الأصول، نسبة ما تم تقييمه، شريط المخاطر، الخوارزميات، البروتوكولات، التغطية |
| Assets | `/quantashield/assets` | قائمة الأصول مع فلترة (`risk`, `algorithm`, `protocol`, `source_type`) |
| Asset | `/quantashield/asset/<id>` | تفاصيل أصل واحد + **الدليل** الذي أنتجه الماسح + سبب التصنيف |
| Roadmap | `/quantashield/roadmap` | خطوات الانتقال مرتبة حسب الأولوية، مع السبب |
| Export | `/quantashield/export.csv` و `.json` | تقرير قابل للتنزيل |

كل رقم في الـ Dashboard رابط يوصل للأصول التي كوّنته، وكل أصل يوصل لدليله.

## هيكل الملفات
```
tor/gui/quantashield/
├── __init__.py        # نقطة الدخول: register_quantashield(app)
├── contract.py        # عقد البيانات (أسماء الحقول) + تحميل CBOM وتطبيعه
├── metrics.py         # حساب الأرقام (دوال نقية، بدون Flask)
├── export.py          # تصدير CSV/JSON
├── routes.py          # المسارات
├── templates/quantashield/   # base, dashboard, assets, asset, roadmap
├── static/qs.css      # التصميم (بدون مكتبات خارجية)
└── sample_data/sample_cbom.json   # بيانات تجريبية مصطنعة
tests/gui/test_quantashield_dashboard.py
```

## كيف تربطه بالتطبيق
سطران في `tor/gui/app.py` (**بعد موافقة تقي**، لأن الملف مشترك):
```python
from tor.gui.quantashield import register_quantashield
register_quantashield(app)
```
لعرض نتائج حقيقية بدل التجريبية:
```python
app.config["QS_CBOM_PATH"] = "/path/to/cbom.json"
```

## عقد البيانات (يحتاج اعتماد تقي ومحمد)
الحقول معرفة في `contract.py` (`FIELDS`). المهم:
`asset_id, asset_name, algorithm, protocol, source_type, source, location, scan_id, evidence` من جهة تقي/الحسن،
و`risk_level, risk_score, priority, reason, recommended_action` من جهة محمد.
أي تغيير بالأسماء يتم في ملف واحد فقط.

## مبادئ العرض
- **Unknown ≠ خطر مؤكد:** يظهر كـ "not assessed" بنمط مخطط مختلف، ويُحسب منفصلاً.
- التوصيات **استشارية** وتحتاج مراجعة فنية (مكتوبة في كل صفحة).
- أي نص قادم من الماسح يُعرض بعد الـ escaping، وتصدير CSV يمنع حقن الصيغ.
- الصفحة تعمل بدون إنترنت (لا خطوط ولا سكربتات خارجية) وتدعم الوضع الداكن والطباعة.

## افتراضات يجب تأكيدها
1. شكل ملف الـ CBOM النهائي (القارئ يدعم: قائمة، `{"assets": [...]}`، أو CycloneDX مع خصائص `qs:<field>`).
2. معنى قيم `priority` (حالياً: 1 = Act first، 2 = Plan next، 3+ = Schedule later) من محمد.
3. عزل الجلسات: حالياً بالفلترة عبر `?scan_id=`. التخزين الدائم للجلسات ينتظر تنسيق تقي.

## الاختبار
```bash
poetry run pytest tests/gui -v
poetry run vector gui        # ثم افتح http://localhost:5992/quantashield/
```
