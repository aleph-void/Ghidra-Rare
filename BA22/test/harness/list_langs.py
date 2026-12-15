from ghidra.program.model.lang import LanguageService, LanguageID
for name in ("getDefaultLanguage", "getLanguage", "getLanguageDescription", "getLanguageDescriptions"):
    m = getattr(LanguageService, name)
    print(name, ":", (m.__doc__ or "no doc")[:300].replace("\n", " "))
