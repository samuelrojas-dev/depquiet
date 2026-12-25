import langextract as lx

name = lx.data.Extraction(extraction_class="name", extraction_text="Romeo")
example = lx.data.ExampleData(text="Romeo", extractions=[name])
print(lx.extract(text_or_documents="Juliet", prompt_description="names", examples=[example]))
