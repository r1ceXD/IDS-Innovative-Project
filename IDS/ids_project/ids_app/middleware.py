from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import redirect

# Web pages that can be accessed without being logged in
PUBLIC_PATHS = {'/', '/verify/', '/verify/resend/', '/logout/'}

# Checks through requests, denies the user unless they are logged in or the request is to an open, admin or static path
class LoginRequiredMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        if (request.user.is_authenticated
                or path in PUBLIC_PATHS
                or path.startswith('/admin/')
                or path.startswith(settings.STATIC_URL)):
            return self.get_response(request)
        if path.startswith('/api/'):
            return JsonResponse({'error': 'Authentication required'}, status=401)
        return redirect('login')