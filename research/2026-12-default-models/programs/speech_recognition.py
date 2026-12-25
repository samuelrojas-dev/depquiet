import speech_recognition as sr

recognizer = sr.Recognizer()
audio = sr.AudioData(b"\0\0" * 16000, 16000, 2)
print(recognizer.recognize_openai(audio))
